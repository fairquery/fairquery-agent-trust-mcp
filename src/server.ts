/**
 * Fairquery Agent Trust & Data Safety MCP server (tool registration).
 *
 * FREE tools run entirely on the user's machine (no Apify, no Fairquery endpoint, no secret):
 *   pii_list_detectors, pii_scan_text, pii_redact_text, pii_restore_text, email_check_syntax,
 *   sanctions_list_sources, osv_query_packages (api.osv.dev only), osv_get_vulnerability (api.osv.dev only).
 * PAID tools call public Fairquery Apify Actors with the USER's own APIFY_TOKEN (billed to the user):
 *   pii_guard_documents, email_validate_deliverability, sanctions_screen_names, osv_audit_dependencies, trust_screen_lead.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
    HttpError, LOCAL_ONLY, READ_ONLY_REMOTE, VERSION, actorError, compact, errorResult, getToken, jsonResult, limitArg,
    MISSING_TOKEN_MESSAGE, offsetArg, pagedOutputSchema, pagedResult, proxyActor, runActor, safeFetchJson,
} from './common.js';
import { DETECTORS, detect, type DetectOptions, type Finding } from './lib/detectors.js';
import { Redactor, maskValue } from './lib/redact.js';
import { isDisposable, isFreeProvider, isRole, parseEmail, suggestDomain } from './lib/checks.js';

export const ACTORS = {
    guard: 'fairquery~llm-data-guard-pii-secrets',
    sanctions: 'fairquery~sanctions-watchlist-screener',
    email: 'fairquery~email-validator-mx-disposable',
    osv: 'fairquery~osv-dependency-vulnerability-check',
} as const;

export const PRICING = {
    pii_guard_documents: '$0.0015 per document + $0.0002 per finding',
    email_validate_deliverability: '$0.00079 per email',
    sanctions_screen_names: '$0.003 per name + $0.007 per run',
    osv_audit_dependencies: '$0.0005 per package + $0.0015 per vulnerability found',
    trust_screen_lead: '$0.00079 per lead with email + $0.003 per lead with name (= $0.00379 per full lead) + $0.007 per call for the sanctions run',
};

// ---- input limits for free tools (keep regex work bounded) ----
const MAX_DOC_CHARS = 200_000;
const MAX_TOTAL_CHARS = 500_000;
const MAX_DOCS = 50;

const SANCTIONS_DISCLAIMER =
    'Not a certified screening service. Automated fuzzy matching against public lists; false positives and misses are possible. Review every potential match manually and consult official sources/legal counsel before acting.';
const SANCTIONS_SOURCES = [
    { id: 'OFAC_SDN', name: 'OFAC Specially Designated Nationals (SDN) List', authority: 'US Treasury OFAC', url: 'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV' },
    { id: 'OFAC_CONS', name: 'OFAC Consolidated (non-SDN) Sanctions List', authority: 'US Treasury OFAC', url: 'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/CONS_PRIM.CSV' },
    { id: 'EU', name: 'EU Consolidated Financial Sanctions List', authority: 'European Commission (DG FISMA)', url: 'https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content' },
    { id: 'UK', name: 'UK Sanctions List (incl. OFSI asset-freeze targets)', authority: 'UK FCDO / HM Treasury OFSI', url: 'https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv' },
    { id: 'UN', name: 'UN Security Council Consolidated List', authority: 'United Nations Security Council', url: 'https://scsanctions.un.org/resources/xml/en/consolidated.xml' },
];
const LISTS = ['OFAC_SDN', 'OFAC_CONS', 'EU', 'UK', 'UN'] as const;

const OSV_API = 'https://api.osv.dev/v1';
const ECOSYSTEM_ALIASES: Record<string, string> = {
    npm: 'npm', node: 'npm', pypi: 'PyPI', pip: 'PyPI', python: 'PyPI', go: 'Go', golang: 'Go', maven: 'Maven', java: 'Maven',
    'crates.io': 'crates.io', cargo: 'crates.io', rust: 'crates.io', rubygems: 'RubyGems', gem: 'RubyGems', ruby: 'RubyGems',
    nuget: 'NuGet', packagist: 'Packagist', composer: 'Packagist', pub: 'Pub', hex: 'Hex',
};

const guide = (lines: Record<string, string>) => Object.entries(lines).map(([k, v]) => `${k}: ${v}`).join('\n');

const textsArg = z
    .array(z.string().max(MAX_DOC_CHARS))
    .min(1)
    .max(MAX_DOCS)
    .describe(`Required. 1-${MAX_DOCS} documents (prompt, chat message, log, file content), each <= ${MAX_DOC_CHARS.toLocaleString('en-US')} chars, total <= ${MAX_TOTAL_CHARS.toLocaleString('en-US')} chars. Example: ["Mail jane@acme.com, key AKIAIOSFODNN7EXAMPLE"]`);
const localDetectArgs = {
    entityTypes: z.array(z.string().max(40)).max(40).optional().describe('Optional, default omitted = every local detector. 0-40 detector type names (<= 40 chars, case-insensitive), e.g. ["EMAIL","CREDIT_CARD","AWS_ACCESS_KEY"]. Valid values: the "type" field of pii_list_detectors rows with local:true; unknown names match nothing (no error)'),
    allowList: z.array(z.string().max(500)).max(500).optional().describe('Optional, default [] (nothing exempt). 0-500 exact values (<= 500 chars each) that are never flagged; whole-value, case-insensitive match, not substring. Example: ["support@yourco.com","192.0.2.1"]'),
    entropyScan: z.boolean().default(false).describe('Optional boolean, default false. true also flags unlabeled random-looking tokens of 20-200 chars as HIGH_ENTROPY_STRING (catches unknown key formats; may flag hashes/UUIDs). Example: true'),
    defaultPhoneRegion: z.string().regex(/^[A-Za-z]{2}$/).default('US').describe('Optional, default "US". ISO 3166-1 alpha-2 code (2 letters, pattern ^[A-Za-z]{2}$, case-insensitive) used only for phone numbers written without a +country prefix. Examples: "US", "DE", "GB"'),
};

function checkTotal(texts: string[]) {
    const total = texts.reduce((n, t) => n + t.length, 0);
    return total > MAX_TOTAL_CHARS ? errorResult('INPUT_TOO_LARGE', `Total ${total} chars exceeds ${MAX_TOTAL_CHARS}; split into several calls or use pii_guard_documents.`) : null;
}
function detectOpts(a: { entityTypes?: string[]; allowList?: string[]; entropyScan?: boolean; defaultPhoneRegion?: string }): DetectOptions {
    return {
        detectPii: true, detectSecrets: true, detectNames: false, detectAddresses: false,
        entropyScan: a.entropyScan ?? false, minEntropy: 3.5, defaultPhoneRegion: (a.defaultPhoneRegion ?? 'US').toUpperCase(),
        entityTypes: a.entityTypes ?? [], allowList: a.allowList ?? [],
    };
}
function riskLevel(f: Finding[]): string {
    if (f.some((x) => x.category === 'secret' && x.confidence !== 'low')) return 'critical';
    if (f.some((x) => ['CREDIT_CARD', 'IBAN', 'SSN', 'UK_NINO'].includes(x.type))) return 'high';
    if (f.length) return 'medium';
    return 'none';
}
const countBy = (f: Finding[]) => f.reduce<Record<string, number>>((m, x) => ((m[x.type] = (m[x.type] ?? 0) + 1), m), {});

function emailRow(input: string) {
    const p = parseEmail(input);
    if (!p) return { type: 'email_check', input, email: input.trim(), syntax_valid: false, verdict: 'invalid', reasons: ['INVALID_SYNTAX'], domain: null, local_part: null, did_you_mean: null, is_disposable: null, is_role_account: null, is_free_provider: null, dns_checked: false };
    const sug = suggestDomain(p.domain);
    const disp = isDisposable(p.domain), role = isRole(p.local), free = isFreeProvider(p.domain);
    const reasons = [disp && 'DISPOSABLE_DOMAIN', role && 'ROLE_ACCOUNT', free && 'FREE_PROVIDER', sug && 'POSSIBLE_TYPO', 'DNS_NOT_CHECKED'].filter(Boolean);
    return {
        type: 'email_check', input, email: p.email, syntax_valid: true, local_part: p.local, domain: p.domain,
        verdict: disp || sug ? 'risky' : 'unknown', reasons,
        did_you_mean: sug ? `${p.local}@${sug}` : null, is_disposable: disp, is_role_account: role, is_free_provider: free, dns_checked: false,
    };
}

/** Server-level guide: one rule for every free/paid pair, so agents pick the right sibling. */
export const INSTRUCTIONS = [
    'Fairquery Agent Trust: PII/secret redaction, email checks, sanctions screening and OSV vulnerability lookups. Tools are grouped by prefix (pii_, email_, sanctions_, osv_, trust_).',
    'Rule for every group: start with the free tool; call the paid tool only for what it adds. Paid tools run a Fairquery Apify Actor with YOUR APIFY_TOKEN and are billed to your Apify account; free tools run on your machine (osv_query_packages / osv_get_vulnerability call api.osv.dev directly).',
    'PII: pii_scan_text (find) -> pii_redact_text (sanitize, keep the placeholder map) -> LLM -> pii_restore_text (put originals back). Paid pii_guard_documents only for NER names/addresses, URLs or PDFs. pii_list_detectors (free) lists entity types and every paid price.',
    'Email: email_check_syntax (format, typo, disposable, role; never says "valid") -> paid email_validate_deliverability only when you need DNS/MX/SPF/DMARC.',
    'Sanctions: sanctions_list_sources (coverage, free) -> paid sanctions_screen_names for the actual screening.',
    'OSV: osv_query_packages (exact versions) -> osv_get_vulnerability (details by ID), both free -> paid osv_audit_dependencies only for whole manifests/lockfiles with severity and recommended versions.',
    'trust_screen_lead = email_validate_deliverability + sanctions_screen_names in one call with a merged pass/review/block decision per lead; use it only when a lead needs both checks.',
].join(' ');

export function createServer(): McpServer {
    const server = new McpServer({ name: 'fairquery-agent-trust', version: VERSION }, { instructions: INSTRUCTIONS });

    // ======================= PII / SECRETS =======================
    server.registerTool('pii_list_detectors', {
        title: 'List PII/secret detectors and pricing (free)',
        description: guide({
            WHAT: 'Catalog of every PII and secret entity type, which ones run locally for free (pii_scan_text / pii_redact_text) vs only in the paid Actor (NER names/locations, street addresses, URL/PDF documents), redaction styles, and the price of every paid tool in this server.',
            WHEN: 'Before pii_scan_text / pii_redact_text to pick entityTypes, or to explain coverage and costs to a user.',
            'WHEN NOT': 'To actually scan text (pii_scan_text) or redact it (pii_redact_text).',
            COST: 'Free; no token.',
            RETURNS: 'One catalog object; local:true marks the detectors the free tools run (see PARAMETERS).',
            BEHAVIOR: 'No network calls; local static catalog, instant (<10 ms). No rate limits.',
            PARAMETERS: 'None: call with an empty object {}; the catalog is always complete and cannot be filtered. Its output feeds other tools\' parameters: copy detector "type" values verbatim into entityTypes of pii_scan_text / pii_redact_text (only rows with local:true can match there) or pii_guard_documents (all rows, incl. PERSON / LOCATION / STREET_ADDRESS); redaction_styles keys are the allowed redactionStyle values.',
            EXAMPLE: '{} -> {"detectors":[{"type":"AWS_ACCESS_KEY","category":"secret","local":true},...]}',
        }),
        inputSchema: {},
        outputSchema: { detectors: z.array(z.record(z.string(), z.unknown())), redaction_styles: z.record(z.string(), z.string()), paid_pricing: z.record(z.string(), z.string()) },
        annotations: { title: 'List PII/secret detectors (free)', ...LOCAL_ONLY },
    }, async () => jsonResult({
        detectors: DETECTORS.map((d) => ({ ...d, local: !/detectNames|detectAddresses/.test(d.rule) })),
        redaction_styles: { placeholder: '[EMAIL_1] (reversible with placeholder_map)', mask: 'j***@a***.com, **** **** **** 1111', hash: '[EMAIL:3f2a9c0d1b7e] salted sha256 prefix' },
        paid_pricing: PRICING,
    }));

    server.registerTool('pii_scan_text', {
        title: 'Scan text for PII and secrets locally (free)',
        description: guide({
            WHAT: 'Detect PII (emails, phones, US SSNs, Luhn-valid cards, mod-97 IBANs, UK NINOs, IPv4/IPv6) and secrets (AWS/GitHub/GitLab/Slack/Stripe/Google/OpenAI/Anthropic/HF/npm/SendGrid/Twilio/Azure keys, JWTs, private keys, URL credentials, key=value secrets) in text. Runs 100% on your machine.',
            WHEN: 'Before sending prompts, tickets, logs or files to an LLM or third party; to audit text for leaked credentials. Findings are paged across all documents.',
            'WHEN NOT': 'To get sanitized text use pii_redact_text. For person names/addresses (NER), public URLs or PDFs use pii_guard_documents (paid). Not for images (no OCR).',
            COST: 'Free. Local regex/validators only; no APIFY_TOKEN.',
            RETURNS: 'Paged findings across all documents, each with a masked preview; raw values are never returned. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'No network calls; text never leaves your machine; milliseconds. Max 50 texts, 200,000 chars each, 500,000 total.',
            PARAMETERS: 'texts: one array element per document; each finding carries doc_index = the element\'s 0-based position, and the 500,000-char cap applies to the SUM of all elements (over it -> INPUT_TOO_LARGE; split into several calls). entityTypes: filters findings after detection; names are case-insensitive, unknown names silently match nothing, and NER-only types (PERSON, LOCATION, STREET_ADDRESS) never match here. allowList: compared with the whole matched value, case-insensitively (allow "support@yourco.com", not "yourco.com"). entropyScan: only adds HIGH_ENTROPY_STRING findings; it never removes others. defaultPhoneRegion: affects only national-format numbers such as "030 1234567" (needs "DE"); "+49 ..." numbers parse with any region. limit/offset page the flat findings list across all documents, while meta.documents always summarises every document; fetch the next page with offset = nextOffset until hasMore is false.',
            EXAMPLE: '{"texts":["Mail jane@acme.com, key AKIAIOSFODNN7EXAMPLE"]} -> 2 findings: EMAIL (masked "j***@a***.com"), AWS_ACCESS_KEY; risk_level "critical".',
        }),
        inputSchema: { texts: textsArg, ...localDetectArgs, limit: limitArg(100, 1000), offset: offsetArg },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Scan text for PII/secrets (free, local)', ...LOCAL_ONLY },
    }, async (a) => {
        const tooBig = checkTotal(a.texts);
        if (tooBig) return tooBig;
        const opt = detectOpts(a);
        const docs: Record<string, unknown>[] = [];
        const items: Record<string, unknown>[] = [];
        for (const [i, t] of a.texts.entries()) {
            const f = await detect(t, opt);
            docs.push({ doc_index: i, chars: t.length, finding_count: f.length, counts_by_type: countBy(f), risk_level: riskLevel(f) });
            for (const x of f) items.push({ type: x.type, doc_index: i, category: x.category, rule: x.rule, start: x.start, end: x.end, confidence: x.confidence, masked: maskValue(x) });
        }
        return pagedResult(items, a.offset, a.limit, { documents: docs, engine: 'local' });
    });

    server.registerTool('pii_redact_text', {
        title: 'Redact PII and secrets locally (free)',
        description: guide({
            WHAT: 'Return sanitized copies of texts with every local PII/secret finding replaced (placeholder [EMAIL_1], mask, or salted hash). Placeholders are consistent across documents in one call. Runs 100% on your machine.',
            WHEN: 'Right before sending user data to an LLM/third party. Use returnPlaceholderMap=true if you need to restore originals in the LLM answer later.',
            'WHEN NOT': 'For a findings report only use pii_scan_text. For names/addresses NER, URLs or PDFs use pii_guard_documents (paid).',
            COST: 'Free; no token.',
            RETURNS: 'One "redacted_document" row per text with output_text; meta.placeholder_map only when requested. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'Same input gives the same output except redactionStyle "hash" (random per-call salt). No network calls; local, milliseconds. Max 50 texts, 200,000 chars each, 500,000 total.',
            PARAMETERS: 'texts: one element per document, 500,000 chars in total; the same value gets the same placeholder in every document of one call ([EMAIL_1] everywhere), but numbering restarts on each call. redactionStyle: "placeholder" is the only reversible style; "mask" keeps a few characters for human review; "hash" output differs between calls (random salt), so do not compare hashes across calls. returnPlaceholderMap: only has an effect with redactionStyle="placeholder" (ignored for mask/hash); the map in meta.placeholder_map holds the ORIGINAL values, so keep it out of the LLM prompt and restore answers with pii_restore_text (free, local). entityTypes / allowList / entropyScan / defaultPhoneRegion: identical semantics to pii_scan_text (filter after detection, whole-value case-insensitive allow-list). limit/offset page whole documents (one item per text, default 10 per page), not findings.',
            EXAMPLE: '{"texts":["Call +1 415 555 0100 or mail jane@acme.com"]} -> output_text "Call [PHONE_1] or mail [EMAIL_1]".',
        }),
        inputSchema: {
            texts: textsArg,
            redactionStyle: z.enum(['placeholder', 'mask', 'hash']).default('placeholder').describe('Optional, one of "placeholder" | "mask" | "hash", default "placeholder". "placeholder" = [EMAIL_1] (reversible); "mask" = j***@a***.com, **** **** **** 1111; "hash" = [EMAIL:3f2a9c0d1b7e] (salted sha256 prefix, random per-call salt). Example: "mask"'),
            returnPlaceholderMap: z.boolean().default(false).describe('Optional boolean, default false. true (placeholder style only) adds meta.placeholder_map {"[EMAIL_1]":"jane@acme.com"} containing the ORIGINAL sensitive values. Example: true'),
            ...localDetectArgs,
            limit: limitArg(10, MAX_DOCS),
            offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Redact PII/secrets (free, local)', ...LOCAL_ONLY },
    }, async (a) => {
        const tooBig = checkTotal(a.texts);
        if (tooBig) return tooBig;
        const opt = detectOpts(a);
        const red = new Redactor(a.redactionStyle, crypto.randomUUID(), true);
        const rows: Record<string, unknown>[] = [];
        for (const [i, t] of a.texts.entries()) {
            const f = await detect(t, opt);
            rows.push({ type: 'redacted_document', doc_index: i, chars: t.length, finding_count: f.length, counts_by_type: countBy(f), risk_level: riskLevel(f), output_text: red.apply(t, f).text });
        }
        return pagedResult(rows, a.offset, a.limit, { engine: 'local', redaction_style: a.redactionStyle, ...(a.returnPlaceholderMap && a.redactionStyle === 'placeholder' ? { placeholder_map: red.map } : {}) });
    });

    server.registerTool('pii_restore_text', {
        title: 'Restore placeholders with original values (free, local)',
        description: guide({
            WHAT: 'Put the original values back into texts (typically an LLM answer) that contain placeholders such as [EMAIL_1], using the placeholder map from pii_redact_text or pii_guard_documents. Runs 100% on your machine.',
            WHEN: 'After an LLM or third party answered a prompt you sanitized with pii_redact_text (redactionStyle "placeholder", returnPlaceholderMap=true), before showing the answer to the user.',
            'WHEN NOT': 'To redact (pii_redact_text) or find PII (pii_scan_text). Masked and hashed values cannot be restored; only placeholder style is reversible.',
            COST: 'Free; no token.',
            RETURNS: 'One "restored_document" row per text with output_text, replacements and unknown_placeholders. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'No network calls; the map never leaves your machine; milliseconds. Max 50 texts, 200,000 chars each, 500,000 total; map up to 10,000 entries.',
            PARAMETERS: 'placeholderMap: pass meta.placeholder_map unchanged; every key is replaced wherever it occurs exactly (case-sensitive, longest key first, one pass, so a restored value is never replaced again). unknown_placeholders lists [TYPE_N]-shaped tokens left in the text that the map does not contain (the LLM invented or altered them); they stay as they are. A placeholder the LLM rewrote (e.g. "EMAIL_1" without brackets) is not restored. The output contains the ORIGINAL sensitive values: show it to the user, do not send it back to the LLM. limit/offset page whole documents (default 10 per page).',
            EXAMPLE: '{"texts":["I will email [EMAIL_1] today."],"placeholderMap":{"[EMAIL_1]":"jane@acme.com"}} -> output_text "I will email jane@acme.com today.", replacements 1.',
        }),
        inputSchema: {
            texts: textsArg,
            placeholderMap: z
                .record(z.string().min(1).max(200), z.string().max(10_000))
                .refine((m) => Object.keys(m).length <= 10_000, 'placeholderMap holds at most 10,000 entries')
                .describe('Required. Object placeholder -> original value, as returned in meta.placeholder_map by pii_redact_text (or placeholder_map by pii_guard_documents); keys 1-200 chars, values <= 10,000 chars, <= 10,000 entries. Example: {"[EMAIL_1]":"jane@acme.com","[PHONE_1]":"+14155550100"}'),
            limit: limitArg(10, MAX_DOCS),
            offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Restore placeholders (free, local)', ...LOCAL_ONLY },
    }, async (a) => {
        const tooBig = checkTotal(a.texts);
        if (tooBig) return tooBig;
        const keys = Object.keys(a.placeholderMap).sort((x, y) => y.length - x.length);
        const re = keys.length ? new RegExp(keys.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g') : null;
        const rows = a.texts.map((t, i) => {
            let n = 0;
            const out = re ? t.replace(re, (m) => (n++, a.placeholderMap[m])) : t;
            // Placeholder-shaped tokens still present in the ORIGINAL text that the map did not cover.
            const left = [...new Set((t.match(/\[[A-Z][A-Z0-9_]*_\d+\]/g) ?? []).filter((ph) => !(ph in a.placeholderMap)))];
            return { type: 'restored_document', doc_index: i, chars: t.length, replacements: n, unknown_placeholders: left, output_text: out };
        });
        return pagedResult(rows, a.offset, a.limit, { engine: 'local', map_size: keys.length });
    });

    server.registerTool('pii_guard_documents', {
        title: 'Deep PII/secret guard for documents and URLs (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor llm-data-guard-pii-secrets: everything pii_scan_text does PLUS person-name/location NER, street addresses, public document URLs (txt/md/json/csv/HTML/PDF text layer, <= 10 MB) and restore mode (put originals back into LLM output using a placeholder map).',
            WHEN: 'Only when you need NER names/addresses, files at URLs/PDFs, or the hosted pipeline; for plain text with regex-detectable PII/secrets use pii_scan_text / pii_redact_text (free, local).',
            'WHEN NOT': 'Plain text scans (pii_scan_text / pii_redact_text, free), restoring placeholders in an LLM answer (pii_restore_text, free, same result as restore mode), images (no OCR), email deliverability.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.pii_guard_documents}. Example: 10 docs with 20 findings ~ $0.02.`,
            RETURNS: 'Paged "document" rows (findings masked; output_text in redact/restore modes) or "error" rows. Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT, INPUT_EMPTY.',
            BEHAVIOR: 'Makes network calls: runs the Actor in your Apify account, which may fetch documentUrls. Latency seconds to a few minutes (300 s actor timeout). Up to 1000 texts / 100 URLs (10 MB each).',
            PARAMETERS: 'texts and/or documentUrls: at least one non-empty (the schema marks both optional; neither -> INPUT_EMPTY, not billed); both may be combined and each text or URL becomes one billed document row. mode picks which other fields matter: "detect" ignores redactionStyle/returnPlaceholderMap; "redact" uses them; "restore" ignores all detector flags and only replaces placeholders found in texts using placeholderMap (pass the map from an earlier redact call; a placeholder missing from the map stays as is). returnPlaceholderMap works only with mode="redact" + redactionStyle="placeholder". detectNames / detectAddresses enable English NER (PERSON, LOCATION, STREET_ADDRESS; lower precision, slower) and are required before those names can be used in entityTypes. entityTypes / allowList: same semantics as pii_scan_text (case-insensitive, whole-value allow-list) but up to 1000 allow-list values. Cost scales with documents and findings, so narrow entityTypes to cut finding charges. limit/offset only page the returned rows: every call processes and bills the whole input again (also when only offset changes), so pick a limit (max 1000) that covers all rows instead of paging.',
            EXAMPLE: '{"documentUrls":["https://example.com/report.pdf"],"mode":"redact","detectNames":true}',
        }),
        inputSchema: {
            texts: z.array(z.string().max(1_000_000)).max(1000).optional().describe('Optional if documentUrls is given (at least one of the two is required). 0-1000 documents as plain strings, each <= 1,000,000 chars; one billed document row each. Example: ["Mail jane@acme.com, key AKIAIOSFODNN7EXAMPLE"]'),
            documentUrls: z.array(z.string().url().max(2000)).max(100).optional().describe('Optional if texts is given. 0-100 public http(s) URLs (<= 2000 chars) of txt/md/json/csv/HTML/PDF files (<= 10 MB each, PDF text layer only), fetched by the Actor in Apify cloud. Example: ["https://example.com/a.pdf"]'),
            mode: z.enum(['detect', 'redact', 'restore']).default('redact').describe('Optional, one of "detect" | "redact" | "restore", default "redact". "detect" = findings only; "redact" = findings + output_text; "restore" = replace placeholders in texts with originals from placeholderMap. Example: "detect"'),
            redactionStyle: z.enum(['placeholder', 'mask', 'hash']).default('placeholder').describe('Optional, one of "placeholder" | "mask" | "hash", default "placeholder"; used in mode="redact" only. placeholder = [EMAIL_1] (reversible), mask = j***@a***.com, hash = [EMAIL:3f2a9c0d1b7e]'),
            returnPlaceholderMap: z.boolean().default(false).describe('Optional boolean, default false. true adds placeholder_map (ORIGINAL values) to each row; only with mode="redact" and redactionStyle="placeholder"'),
            placeholderMap: z.record(z.string(), z.string()).optional().describe('Optional; used only with mode="restore". Object mapping placeholder -> original value, as returned by an earlier redact call. Example: {"[EMAIL_1]":"jane@acme.com"}'),
            detectNames: z.boolean().default(false).describe('Optional boolean, default false. true enables English person-name NER (type PERSON; lower precision, slower)'),
            detectAddresses: z.boolean().default(false).describe('Optional boolean, default false. true enables street-address patterns (STREET_ADDRESS) and place-name NER (LOCATION)'),
            entropyScan: z.boolean().default(false).describe('Optional boolean, default false. true also flags unlabeled random-looking tokens (20+ chars) as HIGH_ENTROPY_STRING'),
            entityTypes: z.array(z.string()).max(40).optional().describe('Optional, default omitted = all enabled detectors. 0-40 type names from pii_list_detectors (case-insensitive), e.g. ["EMAIL","PERSON"]; PERSON/LOCATION/STREET_ADDRESS also need detectNames/detectAddresses'),
            allowList: z.array(z.string()).max(1000).optional().describe('Optional, default []. 0-1000 exact values never flagged (whole value, case-insensitive). Example: ["support@yourco.com"]'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Deep PII guard (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...a }) => {
        if (!a.texts?.length && !a.documentUrls?.length) return errorResult('INPUT_EMPTY', 'Provide texts and/or documentUrls.');
        return proxyActor(ACTORS.guard, compact(a), offset, limit, { pricing: PRICING.pii_guard_documents });
    });

    // ======================= EMAIL =======================
    const emailsArg = (max: number) => z.array(z.string().min(1).max(320)).min(1).max(max).describe(`Required. 1-${max} strings, 1-320 chars each, one address per element; bare "jane@acme.com", "Jane <jane@acme.com>" and "mailto:jane@acme.com" forms accepted. Example: ["jane@acme.com","bob@gmial.com"]`);

    server.registerTool('email_check_syntax', {
        title: 'Check email syntax, typos, disposable & role (free)',
        description: guide({
            WHAT: 'Offline email checks: RFC-style syntax + normalization, common domain typo "did you mean" (gmial.com -> gmail.com), disposable/temporary domain (bundled CC0 list, ~thousands of domains), role account (info@, sales@), free webmail provider.',
            WHEN: 'Fast pre-filtering of signups or lead lists, before paying for email_validate_deliverability.',
            'WHEN NOT': 'Does NOT check DNS/MX - it cannot tell whether the domain receives mail (verdict is "invalid", "risky" or "unknown", never "valid"). Use email_validate_deliverability (paid) for MX/SPF/DMARC.',
            COST: 'Free; local, no token.',
            RETURNS: 'Paged "email_check" rows; verdict is invalid | risky | unknown, never valid (dns_checked is always false).',
            BEHAVIOR: 'No network calls (no DNS/SMTP); synchronous and CPU-bound, no rate limits: 10,000 addresses (the per-call maximum) return in well under a second.',
            PARAMETERS: 'emails: each element is parsed on its own (one address per element; a comma-separated list in one element is INVALID_SYNTAX, not split). Before checking, "Name <addr>" is reduced to addr, a leading "mailto:" is dropped, the domain is lowercased (local part keeps its case), a trailing dot is removed and IDN domains are converted to punycode; the normalized value is returned as email, the original as input. Duplicates are not merged: every element yields one row, in input order. Role detection ignores +tags (sales+eu@ counts as sales@) and disposable matching also covers subdomains of listed domains. limit/offset page those rows; meta.summary always counts verdicts over ALL rows, not just the current page.',
            EXAMPLE: '{"emails":["someone@gmial.com"]} -> verdict "risky", reasons ["POSSIBLE_TYPO","DNS_NOT_CHECKED"], did_you_mean "someone@gmail.com".',
        }),
        inputSchema: { emails: emailsArg(10_000), limit: limitArg(100, 1000), offset: offsetArg },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Check email syntax (free, local)', ...LOCAL_ONLY },
    }, async ({ emails, limit, offset }) => {
        const rows = emails.map(emailRow);
        const summary = rows.reduce<Record<string, number>>((m, r) => ((m[r.verdict] = (m[r.verdict] ?? 0) + 1), m), {});
        return pagedResult(rows, offset, limit, { summary, engine: 'local' });
    });

    server.registerTool('email_validate_deliverability', {
        title: 'Validate email deliverability: MX, SPF, DMARC (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor email-validator-mx-disposable: syntax, domain existence, MX/null-MX, disposable, role, free provider, typo suggestion, SPF/DMARC policy, mail provider; final verdict valid | risky | invalid | unknown.',
            WHEN: 'Only when MX/DNS matters (can the domain receive mail?), e.g. cleaning lists before a send or verifying a lead\'s domain; for format, typo, disposable or role checks use email_check_syntax (free, local) and pre-filter with it to avoid paying for obviously bad rows.',
            'WHEN NOT': 'Offline format/typo checks (free email_check_syntax). Leads that also need sanctions screening: trust_screen_lead (one merged decision). It does not SMTP-probe mailboxes.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.email_validate_deliverability} (+ $0.00005/run). 100 emails ~ $0.08.`,
            RETURNS: 'Paged "email" rows (verdict valid | risky | invalid | unknown with reasons[]) or "error" rows. Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
            BEHAVIOR: 'No email is sent; results change only with live DNS. Makes network calls: runs an Apify Actor (DNS/MX lookups) in your account; latency seconds to minutes (300 s timeout).',
            PARAMETERS: 'emails: elements may also hold comma/semicolon/newline-separated lists or "Name <addr>" forms; the Actor splits them, trims, and skips case-insensitive duplicates, so you pay once per unique address. The allow* flags only decide whether a condition downgrades the verdict to "risky": the matching reason code (ROLE_ACCOUNT, DISPOSABLE_DOMAIN, FREE_PROVIDER) is reported in reasons[] either way, and they can never turn an "invalid" address (bad syntax, no domain, null MX, no mail server) into "valid". POSSIBLE_TYPO and IMPLICIT_MX_ONLY always make it "risky" regardless of flags. Typical presets: B2B lead list = allowFreeProviders false + allowRoleAccounts false; consumer signups = defaults. checkSpfDmarc only adds has_spf / has_dmarc / dmarc_policy fields; it never changes the verdict or the price. limit/offset only page the returned rows: every call validates and bills the whole list again (also when only offset changes), so set limit (max 1000) to cover all rows instead of paging.',
            EXAMPLE: '{"emails":["john@stripe.com"]} -> verdict "valid", has_mx true, mail_provider "Google Workspace / Gmail".',
        }),
        inputSchema: {
            emails: emailsArg(10_000),
            checkSpfDmarc: z.boolean().default(true).describe('Optional boolean, default true. true adds has_spf, has_dmarc and dmarc_policy (none|quarantine|reject) per domain; false skips those DNS lookups. Verdict and price are unaffected'),
            allowRoleAccounts: z.boolean().default(true).describe('Optional boolean, default true. false downgrades role mailboxes (info@, sales@, support@, ...) to verdict "risky"'),
            allowDisposable: z.boolean().default(false).describe('Optional boolean, default false = disposable/temporary-inbox domains (mailinator.com, ...) get verdict "risky"; true stops penalising them'),
            allowFreeProviders: z.boolean().default(true).describe('Optional boolean, default true. false downgrades free webmail (gmail.com, outlook.com, yahoo.com, ...) to "risky"; recommended for B2B lead lists'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Validate email deliverability (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...a }) => proxyActor(ACTORS.email, compact(a), offset, limit, { pricing: PRICING.email_validate_deliverability }));

    // ======================= SANCTIONS =======================
    server.registerTool('sanctions_list_sources', {
        title: 'List covered sanctions lists (free)',
        description: guide({
            WHAT: 'Static list of the official sanctions lists sanctions_screen_names checks (id, name, authority, download URL), the score scale and the legal disclaimer.',
            WHEN: 'To choose the lists parameter, cite sources in a report, or explain coverage before paying.',
            'WHEN NOT': 'To screen a name (sanctions_screen_names, paid). It does not download lists or report freshness.',
            COST: 'Free; no token.',
            RETURNS: 'One static object, including the disclaimer to show with screening results.',
            BEHAVIOR: 'No network calls; static local catalog, instant. No rate limits.',
            PARAMETERS: 'None: call with an empty object {}; the result is static and cannot be filtered. Its output feeds sanctions_screen_names: each sources[].id (OFAC_SDN, OFAC_CONS, EU, UK, UN) is a valid value for its lists parameter, and score_scale explains how its minScore threshold is applied.',
            EXAMPLE: '{} -> {"sources":[{"id":"OFAC_SDN","authority":"US Treasury OFAC",...},...]}',
        }),
        inputSchema: {},
        outputSchema: { sources: z.array(z.record(z.string(), z.string())), score_scale: z.string(), disclaimer: z.string(), pricing: z.string() },
        annotations: { title: 'List sanctions sources (free)', ...LOCAL_ONLY },
    }, async () => jsonResult({ sources: SANCTIONS_SOURCES, score_scale: '0-100 fuzzy name similarity (order-, case- and diacritics-insensitive); default threshold 85', disclaimer: SANCTIONS_DISCLAIMER, pricing: PRICING.sanctions_screen_names }));

    const sanctionsQuery = z.object({
        name: z.string().min(1).max(300).describe('Required. Person or organisation name, 1-300 chars, any order/case/diacritics, e.g. "Banco Nacional de Cuba"'),
        id: z.string().max(200).optional().describe('Optional, <= 200 chars. Your own reference echoed back in the row, e.g. "cust-42"'),
        country: z.string().max(60).optional().describe('Optional, <= 60 chars. ISO 3166-1 alpha-2 code ("IR") or English country name ("Iran"); adds country_match true/false to each match, does not filter'),
        dateOfBirth: z.string().regex(/^\d{4}(-\d{2}-\d{2})?$/).optional().describe('Optional. Format YYYY or YYYY-MM-DD (pattern ^\\d{4}(-\\d{2}-\\d{2})?$), e.g. "1939" or "1939-04-19"; listed individuals whose birth year differs by more than 1 year are dropped'),
        entityType: z.enum(['individual', 'entity', 'any']).optional().describe('Optional, one of "individual" | "entity" | "any", default "any". "entity" = organisations, vessels, aircraft'),
    });
    server.registerTool('sanctions_screen_names', {
        title: 'Screen names against OFAC/EU/UK/UN sanctions (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor sanctions-watchlist-screener: fuzzy-match people/organisations against OFAC SDN, OFAC Consolidated, EU, UK and UN lists from the official sources (re-downloaded when the cached copy in your Apify account is older than 6 h; every row reports each list\'s publication date); optional country/DOB filters.',
            WHEN: 'KYC/KYB onboarding, vendor/counterparty checks, bulk re-screening. Put all names in ONE call (each call is one run with its own start fee; list loading takes ~2-5 s from the cache, or 10-40 s, up to ~60 s, when lists are re-downloaded).',
            'WHEN NOT': 'PEP/adverse media, certified compliance decisions. For coverage info use free sanctions_list_sources. Leads that also have an email to validate: trust_screen_lead (one merged decision).',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.sanctions_screen_names}. 200 names in one call ~ $0.61.`,
            RETURNS: `Paged "screening" rows (status potential_match | no_match, matches[] best first, lists_unavailable) or "error" rows. Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT. ${SANCTIONS_DISCLAIMER}`,
            BEHAVIOR: 'Results are stable for a given list snapshot. Makes network calls: runs an Apify Actor in your account; latency seconds to minutes (300 s timeout). Up to 10,000 names.',
            PARAMETERS: 'names and/or queries: at least one non-empty (the schema marks both optional; neither -> INPUT_EMPTY, not billed). Both may be combined; every entry is billed once, so use names for bare strings and queries when you have country/dateOfBirth/entityType or want your own id echoed. In queries, dateOfBirth removes listed individuals born more than 1 year apart, while country never removes matches (it only sets country_match); entityType "entity" covers organisations, vessels and aircraft. lists: omit to screen all five; a list that cannot be downloaded is reported in lists_unavailable instead of failing the run. minScore: a match is returned only if its 0-100 similarity is >= minScore; 85 balances recall and noise, 90-95 for large batches, 75-80 for transliterated names; it does not change the price. maxMatchesPerName caps matches[] only; match_count still reports all matches. limit/offset only page the returned rows: every call screens and bills all names again (also when only offset changes), so set limit (max 1000) to cover all rows instead of paging.',
            EXAMPLE: '{"queries":[{"name":"Banco Nacional de Cuba","entityType":"entity"}],"minScore":90} -> status potential_match (OFAC_SDN).',
        }),
        inputSchema: {
            names: z.array(z.string().min(1).max(300)).max(10_000).optional().describe('Optional if queries is given (at least one is required). 0-10000 plain person/organisation names, 1-300 chars each. Example: ["Acme Trading LLC","Banco Nacional de Cuba"]'),
            queries: z.array(sanctionsQuery).max(10_000).optional().describe('Optional if names is given. 0-10000 {name, id?, country?, dateOfBirth?, entityType?} objects. Example: [{"name":"Ali Khamenei","id":"cust-42","country":"IR","dateOfBirth":"1939","entityType":"individual"}]'),
            lists: z.array(z.enum(LISTS)).optional().describe('Optional, default all five. Any subset of "OFAC_SDN" | "OFAC_CONS" | "EU" | "UK" | "UN" (ids from sanctions_list_sources). Example: ["OFAC_SDN","EU"]'),
            minScore: z.number().int().min(60).max(100).default(85).describe('Optional integer 60-100, default 85. Minimum 0-100 fuzzy name-similarity score for a match; 90+ = fewer false positives, ~80 = more recall. Example: 90'),
            maxMatchesPerName: z.number().int().min(1).max(100).default(10).describe('Optional integer 1-100, default 10. Max entries in matches[] per name (best first); match_count still reports the total. Example: 3'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Screen sanctions (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...a }) => {
        if (!a.names?.length && !a.queries?.length) return errorResult('INPUT_EMPTY', 'Provide names and/or queries.');
        return proxyActor(ACTORS.sanctions, compact(a), offset, limit, { pricing: PRICING.sanctions_screen_names, disclaimer: SANCTIONS_DISCLAIMER });
    });

    // ======================= OSV =======================
    const pkgSchema = z.object({
        ecosystem: z.string().min(1).max(40).describe('Required, 1-40 chars, case-insensitive. One of npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Pub, Hex; aliases node, pip, python, golang, java, cargo, rust, gem, ruby, composer accepted. Example: "npm"'),
        name: z.string().min(1).max(300).describe('Required, 1-300 chars. Package name exactly as published: npm "lodash" or "@scope/pkg", PyPI "django", Go module path "github.com/gin-gonic/gin", Maven "groupId:artifactId" e.g. "org.apache.logging.log4j:log4j-core"'),
        version: z.string().min(1).max(100).describe('Required, 1-100 chars. One exact version without range operators or "v" prefix, e.g. "4.17.20" (not "^4.17.0"); Go uses "v1.9.0"'),
    });

    server.registerTool('osv_query_packages', {
        title: 'Check package versions for known vulnerabilities (free, OSV.dev)',
        description: guide({
            WHAT: 'Query the public OSV.dev database (api.osv.dev querybatch) directly from your machine for exact package versions; returns which are vulnerable and the advisory IDs.',
            WHEN: 'Quick "is lodash 4.17.20 vulnerable?" checks for up to 200 packages; then osv_get_vulnerability for details of specific IDs.',
            'WHEN NOT': 'Parsing manifests/lockfiles, severity filtering, fixed/recommended versions in one shot -> osv_audit_dependencies (paid).',
            COST: 'Free; no token, nothing sent to Fairquery or Apify.',
            RETURNS: 'Paged "package" rows (vulnerable, vuln_ids) or per-entry INVALID_ECOSYSTEM "error" rows. Tool errors: OSV_FETCH_FAILED (retryable).',
            BEHAVIOR: 'One HTTPS request to api.osv.dev (Google-run public API) for all packages; typically <2 s, 20 s timeout. Results change only when OSV publishes advisories.',
            PARAMETERS: 'packages: each entry is checked independently and returns exactly one row, in input order. ecosystem is case-insensitive and accepts aliases (pip -> PyPI, cargo -> crates.io, gem -> RubyGems, golang -> Go); an unknown ecosystem yields a per-entry INVALID_ECOSYSTEM error row while the other entries still run. version must be one exact released version: a range such as "^4.17.0" or ">=2" is not resolved and normally returns no vulnerabilities (a false "safe"), so pin versions from your lockfile first. Duplicate entries are queried and returned twice. limit/offset page the rows (all packages are sent to OSV in a single request); meta.vulnerable_count counts all packages, not only the page.',
            EXAMPLE: '{"packages":[{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]} -> vulnerable true, vuln_ids ["GHSA-35jh-r3h4-6jhm",...].',
        }),
        inputSchema: { packages: z.array(pkgSchema).min(1).max(200).describe('Required. 1-200 {ecosystem, name, version} objects, one exact version each. Example: [{"ecosystem":"npm","name":"lodash","version":"4.17.20"},{"ecosystem":"PyPI","name":"django","version":"3.2.0"}]'), limit: limitArg(100, 200), offset: offsetArg },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Query OSV.dev (free)', ...READ_ONLY_REMOTE },
    }, async ({ packages, limit, offset }) => {
        const norm = packages.map((p) => ({ ...p, eco: ECOSYSTEM_ALIASES[p.ecosystem.toLowerCase()] ?? (Object.values(ECOSYSTEM_ALIASES).includes(p.ecosystem) ? p.ecosystem : null) }));
        const valid = norm.filter((p) => p.eco);
        let results: { vulns?: { id: string }[] }[] = [];
        try {
            if (valid.length) {
                const body = (await safeFetchJson(`${OSV_API}/querybatch`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ queries: valid.map((p) => ({ package: { ecosystem: p.eco, name: p.name }, version: p.version })) }) })) as { results: { vulns?: { id: string }[] }[] };
                results = body.results ?? [];
            }
        } catch (e) {
            return errorResult('OSV_FETCH_FAILED', e instanceof Error ? e.message : String(e), true);
        }
        let k = 0;
        const rows = norm.map((p) => {
            if (!p.eco) return { type: 'error', code: 'INVALID_ECOSYSTEM', message: `Unknown ecosystem "${p.ecosystem}"`, retryable: false, name: p.name, version: p.version };
            const ids = (results[k++]?.vulns ?? []).map((v) => v.id);
            return { type: 'package', ecosystem: p.eco, name: p.name, version: p.version, vulnerable: ids.length > 0, vuln_count: ids.length, vuln_ids: ids, osv_url: `https://osv.dev/list?ecosystem=${encodeURIComponent(p.eco)}&q=${encodeURIComponent(p.name)}` };
        });
        return pagedResult(rows, offset, limit, { vulnerable_count: rows.filter((r) => (r as { vulnerable?: boolean }).vulnerable).length, source: 'https://api.osv.dev/v1/querybatch' });
    });

    server.registerTool('osv_get_vulnerability', {
        title: 'Get vulnerability advisory details (free, OSV.dev)',
        description: guide({
            WHAT: 'Fetch full OSV records (summary, details, aliases, severity vectors, affected ranges, fixed versions, references) for advisory IDs directly from api.osv.dev.',
            WHEN: 'You have IDs (from osv_query_packages or a report) and need details or the fixed version.',
            'WHEN NOT': 'To find which vulns affect a package version (osv_query_packages, free) or a whole manifest (osv_audit_dependencies, paid).',
            COST: 'Free; no token.',
            RETURNS: 'Paged "vulnerability" rows with the raw OSV record fields, or "error" rows (VULN_NOT_FOUND | OSV_FETCH_FAILED, see PARAMETERS).',
            BEHAVIOR: 'One HTTPS call per ID to api.osv.dev, in parallel; typically <2 s, 20 s timeout each. Max 25 IDs per call.',
            PARAMETERS: 'ids: each ID is fetched separately (in parallel) and yields exactly one row in input order, so one bad ID never fails the others: an unknown ID returns a VULN_NOT_FOUND row (not retryable), a network/5xx problem an OSV_FETCH_FAILED row (retryable - retry just that ID). Prefer the ecosystem/GHSA IDs returned by osv_query_packages (vuln_ids); a CVE-... ID only resolves when OSV indexes that CVE as its own record, otherwise look up the GHSA alias. IDs are matched as given (no trimming of URLs or prefixes), and duplicates are fetched twice. limit/offset only page the returned rows; every call re-fetches all given IDs, so for a next page resend the same ids with offset = nextOffset.',
            EXAMPLE: '{"ids":["GHSA-35jh-r3h4-6jhm"]} -> lodash command injection, fixed in 4.17.21.',
        }),
        inputSchema: { ids: z.array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/)).min(1).max(25).describe('Required. 1-25 OSV advisory IDs, 3-100 chars each, pattern ^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$ (letters, digits, . _ : -). Formats: GHSA-xxxx-xxxx-xxxx, PYSEC-YYYY-N, GO-YYYY-NNNN, RUSTSEC-YYYY-NNNN, CVE-YYYY-NNNNN. Example: ["GHSA-35jh-r3h4-6jhm","PYSEC-2021-9","GO-2022-0969"]'), limit: limitArg(25, 25), offset: offsetArg },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Get OSV advisory (free)', ...READ_ONLY_REMOTE },
    }, async ({ ids, limit, offset }) => {
        const rows = await Promise.all(ids.map(async (id) => {
            try {
                const v = (await safeFetchJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`)) as Record<string, unknown>;
                return { type: 'vulnerability', ...v, osv_url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}` };
            } catch (e) {
                if (e instanceof HttpError && e.status === 404) return { type: 'error', code: 'VULN_NOT_FOUND', message: `OSV has no record ${id}`, retryable: false, id };
                return { type: 'error', code: 'OSV_FETCH_FAILED', message: e instanceof Error ? e.message : String(e), retryable: true, id };
            }
        }));
        return pagedResult(rows, offset, limit);
    });

    server.registerTool('osv_audit_dependencies', {
        title: 'Audit dependencies/manifests with fix recommendations (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor osv-dependency-vulnerability-check: parses package.json, package-lock.json (v1-v3), requirements.txt or go.mod (or a package list), checks OSV, and returns per-package max severity/CVSS, fixed versions, a recommended upgrade version and one row per vulnerability (deduped aliases).',
            WHEN: 'Only for manifests, severity filtering or fix recommendations: full project audits from a pasted manifest, CI-style reports; for a few exact versions use osv_query_packages (free).',
            'WHEN NOT': 'Quick checks of a few exact versions (osv_query_packages, free) or one advisory (osv_get_vulnerability, free).',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.osv_audit_dependencies} (+ $0.00005/run). Use minSeverity="HIGH" to cut vuln rows. lodash+django (2 pkgs, 41 vulns) ~ $0.06.`,
            RETURNS: 'Paged rows type="package" (vulnerable, vuln_count, max_severity, fixed_versions, recommended_version), type="vulnerability" (id, cve_ids, severity, cvss_score, fixed_versions, osv_url) or type="error". Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
            BEHAVIOR: 'Makes network calls: runs an Apify Actor (querying OSV.dev) in your account; latency seconds to minutes (300 s timeout). Up to 1000 packages or a 2,000,000-char manifest.',
            PARAMETERS: 'packages or manifestText = input (one required); manifestType = format, default auto-detect; minSeverity = only report at/above ALL|LOW|MEDIUM|HIGH|CRITICAL (default ALL); includeDevDependencies (default true); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"manifestText":"django==3.2.0\\nrequests==2.19.0","minSeverity":"HIGH"}',
        }),
        inputSchema: {
            packages: z.array(pkgSchema).max(1000).optional().describe('Optional if manifestText is given (at least one is required). 0-1000 {ecosystem, name, version} objects with exact versions; billed per package. Example: [{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]'),
            manifestText: z.string().max(2_000_000).optional().describe('Optional if packages is given. Raw file content (<= 2,000,000 chars) of package.json, package-lock.json (v1-v3), requirements.txt (== pins) or go.mod; parsed packages are added to packages. Example: "django==3.2.0\\nrequests==2.19.0"'),
            manifestType: z.enum(['auto', 'package.json', 'package-lock.json', 'requirements.txt', 'go.mod']).default('auto').describe('Optional, one of "auto" | "package.json" | "package-lock.json" | "requirements.txt" | "go.mod", default "auto" (detect from content). Set it when detection fails (MANIFEST_UNDETECTED)'),
            minSeverity: z.enum(['ALL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).default('ALL').describe('Optional, one of "ALL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL", default "ALL". Only emit (and bill) vulnerability rows at or above this severity; package rows are always emitted. Example: "HIGH"'),
            includeDevDependencies: z.boolean().default(true).describe('Optional boolean, default true. false skips devDependencies (package.json) and dev packages (package-lock.json); no effect on requirements.txt / go.mod'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Audit dependencies (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...a }) => {
        if (!a.packages?.length && !a.manifestText) return errorResult('INPUT_EMPTY', 'Provide packages and/or manifestText.');
        return proxyActor(ACTORS.osv, compact({ ...a, packages: a.packages ?? [] }), offset, limit, { pricing: PRICING.osv_audit_dependencies });
    });

    // ======================= COMBINED =======================
    server.registerTool('trust_screen_lead', {
        title: 'Screen leads: email deliverability + sanctions (paid)',
        description: guide({
            WHAT: 'One call per batch of leads/counterparties: runs email_validate_deliverability on their emails and sanctions_screen_names on their person/company names IN PARALLEL, then merges results per lead with an overall decision: block (invalid email or sanctions potential_match), review (risky email), pass.',
            WHEN: 'Onboarding customers/vendors, qualifying inbound leads, CRM hygiene where both email quality and sanctions exposure matter.',
            'WHEN NOT': 'Email only -> email_validate_deliverability; names only -> sanctions_screen_names (same per-item prices, no merge step). Free pre-filter first: email_check_syntax. Use this tool only when a lead needs both checks and one decision.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.trust_screen_lead}. 100 full leads ~ $0.39.`,
            RETURNS: 'Paged "lead" rows (decision pass | review | block with reasons[]; sanctions_matches holds the top 3); meta.summary counts by decision. Partial failure: the affected check shows "unavailable" and meta.errors lists codes. Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING.',
            BEHAVIOR: 'No email is sent. Runs the email and sanctions Apify Actors in parallel (2 runs per call) in your account; ~5-45 s (sanctions lists come from a cache at most 6 h old, or are downloaded), 300 s timeout.',
            PARAMETERS: 'leads: each record needs email and/or name (if no lead has either -> INPUT_EMPTY, nothing billed); a lead with only an email skips sanctions (sanctions_status "not_checked") and one with only a name skips email (email_verdict "not_checked"), so a lead is billed for each check it gets (prices under COST), plus the per-call sanctions run fee when any lead has a name. Identical emails across leads are validated and billed once. ref joins sanctions results back to the lead, so keep refs unique (default = the lead\'s 0-based index as a string). country and entityType apply to that lead\'s sanctions check only: entityType filters candidates, while country only annotates matches (never removes them). minScore: sanctions similarity threshold; default 88 here (stricter than the 85 of sanctions_screen_names) to keep block decisions low-noise; each name returns at most its top 3 matches. allowFreeProviders=false turns gmail.com-type addresses into email_verdict "risky", i.e. decision "review" (never "block"). Decision precedence: any sanctions potential_match or invalid email -> block; else risky email or an incomplete check -> review; else pass. limit/offset page the merged lead rows, but every call re-runs and re-bills both checks for all leads (also when only offset changes), so set limit (max 1000) to cover all leads; meta.summary counts all leads.',
            EXAMPLE: '{"leads":[{"ref":"L1","email":"cfo@acme.com","name":"Acme Trading LLC","country":"US"}]} -> {decision:"pass",email_verdict:"valid",sanctions_status:"no_match"}',
        }),
        inputSchema: {
            leads: z.array(z.object({
                ref: z.string().max(200).optional().describe('Optional, <= 200 chars, must be unique per call. Your ID echoed back as ref, e.g. "crm-123"; default = the lead\'s 0-based index as a string ("0", "1", ...)'),
                email: z.string().max(320).optional().describe('Optional (email and/or name required), <= 320 chars. One email address, e.g. "cfo@acme.com"; "Name <addr>" accepted'),
                name: z.string().max(300).optional().describe('Optional (email and/or name required), <= 300 chars. Person or company name to sanctions-screen, e.g. "Acme Trading LLC"'),
                country: z.string().max(60).optional().describe('Optional, <= 60 chars. ISO 3166-1 alpha-2 code ("US") or English country name; sets country_match on sanctions matches, does not filter'),
                entityType: z.enum(['individual', 'entity', 'any']).optional().describe('Optional, one of "individual" | "entity" | "any", default "any". Restricts sanctions candidates for this lead\'s name'),
            })).min(1).max(1000).describe('Required. 1-1000 lead objects {ref?, email?, name?, country?, entityType?}; each needs email and/or name. Example: [{"ref":"L1","email":"cfo@acme.com","name":"Acme Trading LLC","country":"US","entityType":"entity"}]'),
            minScore: z.number().int().min(60).max(100).default(88).describe('Optional integer 60-100, default 88. Minimum 0-100 fuzzy name-similarity for a sanctions potential_match (which blocks the lead). Example: 92'),
            allowFreeProviders: z.boolean().default(true).describe('Optional boolean, default true. false makes free webmail (gmail.com, outlook.com, ...) email_verdict "risky" -> decision "review"; recommended for B2B'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Screen leads (paid)', ...READ_ONLY_REMOTE },
    }, async ({ leads, minScore, allowFreeProviders, limit, offset }) => {
        if (!leads.some((l) => l.email || l.name)) return errorResult('INPUT_EMPTY', 'Each lead needs email and/or name.');
        const token = getToken();
        if (!token) return errorResult('APIFY_TOKEN_MISSING', MISSING_TOKEN_MESSAGE);
        const withRef = leads.map((l, i) => ({ ...l, ref: l.ref ?? String(i) }));
        const emails = [...new Set(withRef.map((l) => l.email?.trim()).filter((e): e is string => !!e))];
        const qs = withRef.filter((l) => l.name).map((l) => compact({ name: l.name, id: l.ref, country: l.country, entityType: l.entityType }));
        const errors: Record<string, unknown>[] = [];
        const [er, sr] = await Promise.all([
            emails.length ? runActor(ACTORS.email, { emails, allowFreeProviders }, token).catch((e) => (errors.push({ check: 'email', ...JSON.parse(actorError(e).content[0].text) }), null)) : [],
            qs.length ? runActor(ACTORS.sanctions, { queries: qs, minScore, maxMatchesPerName: 3 }, token).catch((e) => (errors.push({ check: 'sanctions', ...JSON.parse(actorError(e).content[0].text) }), null)) : [],
        ]);
        type Row = Record<string, unknown>;
        const byEmail = new Map<string, Row>();
        for (const r of (er ?? []) as Row[]) if (r.type === 'email') { byEmail.set(String(r.input ?? '').trim().toLowerCase(), r); byEmail.set(String(r.email ?? '').toLowerCase(), r); }
        const byRef = new Map<string, Row>();
        for (const r of (sr ?? []) as Row[]) if (r.type === 'screening') byRef.set(String((r as Row).id ?? (r.query as Row | undefined)?.id ?? r.query), r);
        const rows = withRef.map((l) => {
            const e = l.email ? byEmail.get(l.email.trim().toLowerCase()) : undefined;
            const s = l.name ? byRef.get(l.ref) : undefined;
            const reasons: string[] = [];
            const ev = l.email ? (e?.verdict as string) ?? (er === null ? 'unavailable' : 'unknown') : 'not_checked';
            const ss = l.name ? (s?.status as string) ?? (sr === null ? 'unavailable' : 'unknown') : 'not_checked';
            if (ss === 'potential_match') reasons.push('SANCTIONS_POTENTIAL_MATCH');
            if (ev === 'invalid') reasons.push('EMAIL_INVALID');
            if (ev === 'risky') reasons.push('EMAIL_RISKY');
            if (ev === 'unavailable' || ss === 'unavailable' || ev === 'unknown' || ss === 'unknown') reasons.push('CHECK_INCOMPLETE');
            const decision = reasons.some((r) => r === 'SANCTIONS_POTENTIAL_MATCH' || r === 'EMAIL_INVALID') ? 'block' : reasons.length ? 'review' : 'pass';
            return {
                type: 'lead', ref: l.ref, email: l.email ?? null, name: l.name ?? null, decision, reasons,
                email_verdict: ev, email_reasons: e?.reasons ?? null, did_you_mean: e?.did_you_mean ?? null,
                sanctions_status: ss, sanctions_best_score: s?.best_score ?? null,
                sanctions_matches: Array.isArray(s?.matches) ? (s!.matches as unknown[]).slice(0, 3) : [],
            };
        });
        const summary = rows.reduce<Record<string, number>>((m, r) => ((m[r.decision] = (m[r.decision] ?? 0) + 1), m), {});
        return pagedResult(rows, offset, limit, { summary, errors, emails_checked: emails.length, names_screened: qs.length, pricing: PRICING.trust_screen_lead, disclaimer: SANCTIONS_DISCLAIMER });
    });

    return server;
}
