/**
 * Fairquery Agent Trust & Data Safety MCP server (tool registration).
 *
 * FREE tools run entirely on the user's machine (no Apify, no Fairquery endpoint, no secret):
 *   pii_list_detectors, pii_scan_text, pii_redact_text, email_check_syntax,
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
    pii_guard_documents: '$0.003 per document + $0.0005 per finding',
    email_validate_deliverability: '$0.002 per email',
    sanctions_screen_names: '$0.005 per name',
    osv_audit_dependencies: '$0.0009 per package + $0.0028 per vulnerability found',
    trust_screen_lead: '$0.002 per lead with email + $0.005 per lead with name (= $0.007 per full lead)',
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
    entityTypes: z.array(z.string().max(40)).max(40).optional().describe('Only report these types, e.g. ["EMAIL","CREDIT_CARD","AWS_ACCESS_KEY"]. Omit = all local detectors. Valid names: pii_list_detectors'),
    allowList: z.array(z.string().max(500)).max(500).optional().describe('Exact values never flagged (case-insensitive), e.g. ["support@yourco.com"]. Default []'),
    entropyScan: z.boolean().default(false).describe('Also flag unlabeled random-looking 20-200 char tokens as HIGH_ENTROPY_STRING (default false; may flag hashes/IDs)'),
    defaultPhoneRegion: z.string().regex(/^[A-Za-z]{2}$/).default('US').describe('ISO 3166-1 alpha-2 region for phones without +prefix, e.g. "US" (default), "DE", "GB"'),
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

export function createServer(): McpServer {
    const server = new McpServer({ name: 'fairquery-agent-trust', version: VERSION });

    // ======================= PII / SECRETS =======================
    server.registerTool('pii_list_detectors', {
        title: 'List PII/secret detectors and pricing (free)',
        description: guide({
            WHAT: 'Catalog of every PII and secret entity type, which ones run locally for free (pii_scan_text / pii_redact_text) vs only in the paid Actor (NER names/locations, street addresses, URL/PDF documents), redaction styles, and the price of every paid tool in this server.',
            WHEN: 'Before pii_scan_text / pii_redact_text to pick entityTypes, or to explain coverage and costs to a user.',
            'WHEN NOT': 'To actually scan text (pii_scan_text) or redact it (pii_redact_text).',
            COST: 'Free. Static local data; no network, no token.',
            RETURNS: '{detectors:[{type,category,rule,local}], redaction_styles, paid_pricing}.',
            BEHAVIOR: 'Read-only, no side effects, idempotent (same input -> same output). No network calls; local static catalog, instant (<10 ms). No rate limits.',
            PARAMETERS: 'None; call with {}.',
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
            COST: 'Free. Local regex/validators only; no network, no APIFY_TOKEN, nothing sent anywhere.',
            RETURNS: 'Paged {count,total,offset,hasMore,nextOffset,meta:{documents:[{doc_index,chars,finding_count,counts_by_type,risk_level}]},items:[{doc_index,type,category,rule,start,end,confidence,masked}]}. Raw values are never returned. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'Read-only, no side effects, idempotent (same input -> same output). No network calls; text never leaves your machine; runs locally in milliseconds. Max 50 texts, 200,000 chars each, 500,000 total.',
            PARAMETERS: 'texts = documents to scan (required); entityTypes = restrict detector types (default all); allowList = values never flagged (default none); entropyScan = also flag random-looking tokens (default false); defaultPhoneRegion = region for numbers without +prefix (default US); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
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
            WHEN: 'Right before sending user data to an LLM/third party. Use returnPlaceholderMap=true if you need to restore originals in the LLM answer later (do the restore yourself by string replacement).',
            'WHEN NOT': 'For a findings report only use pii_scan_text. For names/addresses NER, URLs or PDFs use pii_guard_documents (paid).',
            COST: 'Free. Local only; no network, no token.',
            RETURNS: 'Paged {count,total,...,items:[{type:"redacted_document",doc_index,chars,finding_count,counts_by_type,risk_level,output_text}],meta:{placeholder_map?}}. One item per document (page with limit/offset). placeholder_map contains the ORIGINAL sensitive values; omit unless needed. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'Read-only, no side effects, idempotent (same input -> same output). (hash style uses a random per-call salt, so hashes differ between calls). No network calls; local, milliseconds. Max 50 texts, 200,000 chars each, 500,000 total.',
            PARAMETERS: 'texts = documents to redact (required); redactionStyle = placeholder | mask | hash (default placeholder); returnPlaceholderMap = include placeholder->original map (default false); entityTypes/allowList/entropyScan/defaultPhoneRegion as in pii_scan_text; limit = page size (default 10, max 50); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"texts":["Call +1 415 555 0100 or mail jane@acme.com"]} -> output_text "Call [PHONE_1] or mail [EMAIL_1]".',
        }),
        inputSchema: {
            texts: textsArg,
            redactionStyle: z.enum(['placeholder', 'mask', 'hash']).default('placeholder').describe('"placeholder" (default) = [EMAIL_1]; "mask" = j***@a***.com; "hash" = [EMAIL:3f2a9c0d1b7e] (random per-call salt)'),
            returnPlaceholderMap: z.boolean().default(false).describe('Default false. If true (placeholder style), meta.placeholder_map maps "[EMAIL_1]" -> original value'),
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

    server.registerTool('pii_guard_documents', {
        title: 'Deep PII/secret guard for documents and URLs (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor llm-data-guard-pii-secrets: everything pii_scan_text does PLUS person-name/location NER, street addresses, public document URLs (txt/md/json/csv/HTML/PDF text layer, <= 10 MB) and restore mode (put originals back into LLM output using a placeholder map).',
            WHEN: 'You need NER names/addresses, need to scan files at URLs/PDFs, or want the hosted pipeline. For plain text with regex-detectable PII/secrets prefer free pii_scan_text / pii_redact_text.',
            'WHEN NOT': 'Plain text scans (free tools), images (no OCR), email deliverability.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.pii_guard_documents} (Actor ${ACTORS.guard.replace('~', '/')}). Example: 10 docs with 20 findings ~ $0.04.`,
            RETURNS: 'Paged rows: type="document" (id, source, chars, mode, finding_count, counts_by_type, risk_level, findings[] masked, output_text, placeholder_map if requested) or type="error". Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT, INPUT_EMPTY.',
            BEHAVIOR: 'Read-only (does not modify your data), idempotent. Makes network calls: runs an Apify Actor billed to your APIFY_TOKEN; may fetch documentUrls. Latency seconds to a few minutes (300 s actor timeout). Up to 1000 texts / 100 URLs (10 MB each).',
            PARAMETERS: 'texts or documentUrls = input (one required); mode = detect | redact | restore (default redact); redactionStyle (default placeholder); returnPlaceholderMap (default false); placeholderMap = map for restore mode; detectNames / detectAddresses = NER for names / addresses (default false); entropyScan (default false); entityTypes / allowList = restrict / exempt values; limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"documentUrls":["https://example.com/report.pdf"],"mode":"redact","detectNames":true}',
        }),
        inputSchema: {
            texts: z.array(z.string().max(1_000_000)).max(1000).optional().describe('Documents as strings (each <= 1,000,000 chars, max 1000). Optional if documentUrls given'),
            documentUrls: z.array(z.string().url().max(2000)).max(100).optional().describe('Public http(s) URLs of txt/md/json/csv/HTML/PDF files (<= 10 MB each), fetched by the Actor in Apify cloud, max 100. Example: ["https://example.com/a.pdf"]'),
            mode: z.enum(['detect', 'redact', 'restore']).default('redact').describe('"detect" findings only; "redact" (default) also output_text; "restore" replaces placeholders in texts using placeholderMap'),
            redactionStyle: z.enum(['placeholder', 'mask', 'hash']).default('placeholder').describe('Redact style (default placeholder)'),
            returnPlaceholderMap: z.boolean().default(false).describe('Include placeholder_map with original values (default false)'),
            placeholderMap: z.record(z.string(), z.string()).optional().describe('For mode="restore": {"[EMAIL_1]":"jane@acme.com"}'),
            detectNames: z.boolean().default(false).describe('Person-name NER (default false)'),
            detectAddresses: z.boolean().default(false).describe('Street addresses + place-name NER (default false)'),
            entropyScan: z.boolean().default(false).describe('Flag high-entropy tokens (default false)'),
            entityTypes: z.array(z.string()).max(40).optional().describe('Restrict types, e.g. ["EMAIL","PERSON"]'),
            allowList: z.array(z.string()).max(1000).optional().describe('Values never flagged'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Deep PII guard (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...a }) => {
        if (!a.texts?.length && !a.documentUrls?.length) return errorResult('INPUT_EMPTY', 'Provide texts and/or documentUrls.');
        return proxyActor(ACTORS.guard, compact(a), offset, limit, { pricing: PRICING.pii_guard_documents });
    });

    // ======================= EMAIL =======================
    const emailsArg = (max: number) => z.array(z.string().min(1).max(320)).min(1).max(max).describe(`Required. 1-${max} addresses (<= 320 chars each); "Name <addr>" and "mailto:" forms accepted. Example: ["jane@acme.com","bob@gmial.com"]`);

    server.registerTool('email_check_syntax', {
        title: 'Check email syntax, typos, disposable & role (free)',
        description: guide({
            WHAT: 'Offline email checks: RFC-style syntax + normalization, common domain typo "did you mean" (gmial.com -> gmail.com), disposable/temporary domain (bundled CC0 list, ~thousands of domains), role account (info@, sales@), free webmail provider.',
            WHEN: 'Fast pre-filtering of signups or lead lists, before paying for email_validate_deliverability.',
            'WHEN NOT': 'Does NOT check DNS/MX - it cannot tell whether the domain receives mail (verdict is "invalid", "risky" or "unknown", never "valid"). Use email_validate_deliverability (paid) for MX/SPF/DMARC.',
            COST: 'Free. Pure local function; no network, no token.',
            RETURNS: 'Paged items: {type:"email_check",input,email,syntax_valid,local_part,domain,verdict(invalid|risky|unknown),reasons[INVALID_SYNTAX|DISPOSABLE_DOMAIN|ROLE_ACCOUNT|FREE_PROVIDER|POSSIBLE_TYPO|DNS_NOT_CHECKED],did_you_mean,is_disposable,is_role_account,is_free_provider,dns_checked:false}; meta.summary counts by verdict.',
            BEHAVIOR: 'Read-only, no side effects, idempotent (same input -> same output). No network calls (no DNS/SMTP); local, milliseconds. Max 10,000 addresses.',
            PARAMETERS: 'emails = addresses to check (required, 1-10,000); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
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
            WHEN: 'Cleaning lists before a send, verifying a lead\'s domain can receive mail. Pre-filter with free email_check_syntax to avoid paying for obviously bad rows.',
            'WHEN NOT': 'Offline format/typo checks (free email_check_syntax). It does not SMTP-probe mailboxes.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.email_validate_deliverability} (+ $0.00005/run). 100 emails ~ $0.20.`,
            RETURNS: 'Paged rows type="email" (email, domain, verdict, reasons[], has_mx, mx_records, mail_provider, has_spf, has_dmarc, dmarc_policy, did_you_mean, ...) or type="error". Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
            BEHAVIOR: 'Read-only, no side effects (no email is sent), idempotent apart from live DNS changes. Makes network calls: runs an Apify Actor (DNS/MX lookups) billed to your APIFY_TOKEN; latency seconds to minutes (300 s timeout).',
            PARAMETERS: 'emails = addresses (required); checkSpfDmarc = also report SPF/DMARC (default true); allowRoleAccounts = treat info@/sales@ as valid (default true); allowDisposable = treat disposable domains as valid (default false); allowFreeProviders = treat gmail.com etc. as valid, set false for B2B lists (default true); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"emails":["john@stripe.com"]} -> verdict "valid", has_mx true, mail_provider "Google Workspace / Gmail".',
        }),
        inputSchema: {
            emails: emailsArg(10_000),
            checkSpfDmarc: z.boolean().default(true).describe('Also report SPF/DMARC (default true)'),
            allowRoleAccounts: z.boolean().default(true).describe('Default true; false makes role addresses "risky"'),
            allowDisposable: z.boolean().default(false).describe('Default false (disposable = "risky")'),
            allowFreeProviders: z.boolean().default(true).describe('Default true; false makes gmail.com etc. "risky" (B2B lists)'),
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
            COST: 'Free. Static local data; no network, no token.',
            RETURNS: '{sources:[{id,name,authority,url}],score_scale,disclaimer,pricing}.',
            BEHAVIOR: 'Read-only, no side effects, idempotent (same input -> same output). No network calls; static local catalog, instant. No rate limits.',
            PARAMETERS: 'None; call with {}.',
            EXAMPLE: '{} -> {"sources":[{"id":"OFAC_SDN","authority":"US Treasury OFAC",...},...]}',
        }),
        inputSchema: {},
        outputSchema: { sources: z.array(z.record(z.string(), z.string())), score_scale: z.string(), disclaimer: z.string(), pricing: z.string() },
        annotations: { title: 'List sanctions sources (free)', ...LOCAL_ONLY },
    }, async () => jsonResult({ sources: SANCTIONS_SOURCES, score_scale: '0-100 fuzzy name similarity (order-, case- and diacritics-insensitive); default threshold 85', disclaimer: SANCTIONS_DISCLAIMER, pricing: PRICING.sanctions_screen_names }));

    const sanctionsQuery = z.object({
        name: z.string().min(1).max(300).describe('Person or organisation name, e.g. "Banco Nacional de Cuba"'),
        id: z.string().max(200).optional().describe('Your reference echoed back, e.g. "cust-42"'),
        country: z.string().max(60).optional().describe('ISO-2 ("IR") or country name; adds country_match'),
        dateOfBirth: z.string().regex(/^\d{4}(-\d{2}-\d{2})?$/).optional().describe('YYYY or YYYY-MM-DD, e.g. "1939-04-19"'),
        entityType: z.enum(['individual', 'entity', 'any']).optional().describe('Restrict to individuals or entities'),
    });
    server.registerTool('sanctions_screen_names', {
        title: 'Screen names against OFAC/EU/UK/UN sanctions (paid)',
        description: guide({
            WHAT: 'Runs the Fairquery Apify Actor sanctions-watchlist-screener: fuzzy-match people/organisations against OFAC SDN, OFAC Consolidated, EU, UK and UN lists downloaded fresh from official sources each run; optional country/DOB filters.',
            WHEN: 'KYC/KYB onboarding, vendor/counterparty checks, bulk re-screening. Put all names in ONE call (lists download once per run, ~10-40 s).',
            'WHEN NOT': 'PEP/adverse media, certified compliance decisions. For coverage info use free sanctions_list_sources.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.sanctions_screen_names} screened. 200 names ~ $1.00.`,
            RETURNS: `Paged rows type="screening" (query, status potential_match|no_match, best_score, match_count, matches[] with list/programs/countries/score, lists_screened, lists_unavailable, disclaimer) or type="error". Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT. ${SANCTIONS_DISCLAIMER}`,
            BEHAVIOR: 'Read-only, no side effects, idempotent for a given list snapshot. Makes network calls: runs an Apify Actor billed to your APIFY_TOKEN; latency seconds to minutes (300 s timeout). Up to 10,000 names.',
            PARAMETERS: 'names = plain names, or queries = names with country/dateOfBirth/entityType filters (one required); lists = subset of OFAC_SDN, OFAC_CONS, EU, UK, UN (default all); minScore = fuzzy-match threshold 60-100, higher = fewer false positives (default 85); maxMatchesPerName = top matches per name (default 10); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"queries":[{"name":"Banco Nacional de Cuba","entityType":"entity"}],"minScore":90} -> status potential_match (OFAC_SDN).',
        }),
        inputSchema: {
            names: z.array(z.string().min(1).max(300)).max(10_000).optional().describe('Plain names, e.g. ["Acme Trading LLC"]. Optional if queries given'),
            queries: z.array(sanctionsQuery).max(10_000).optional().describe('Names with per-name filters. Optional if names given'),
            lists: z.array(z.enum(LISTS)).optional().describe('Subset of OFAC_SDN, OFAC_CONS, EU, UK, UN (default all five)'),
            minScore: z.number().int().min(60).max(100).default(85).describe('Fuzzy threshold 60-100 (default 85; 90+ fewer false positives)'),
            maxMatchesPerName: z.number().int().min(1).max(100).default(10).describe('Top matches per name 1-100 (default 10)'),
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
        ecosystem: z.string().min(1).max(40).describe('npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Pub, Hex (aliases pip/cargo/gem accepted)'),
        name: z.string().min(1).max(300).describe('Package name, e.g. "lodash", "django", "org.apache.logging.log4j:log4j-core"'),
        version: z.string().min(1).max(100).describe('Exact version, e.g. "4.17.20" (no ranges)'),
    });

    server.registerTool('osv_query_packages', {
        title: 'Check package versions for known vulnerabilities (free, OSV.dev)',
        description: guide({
            WHAT: 'Query the public OSV.dev database (api.osv.dev querybatch) directly from your machine for exact package versions; returns which are vulnerable and the advisory IDs.',
            WHEN: 'Quick "is lodash 4.17.20 vulnerable?" checks for up to 200 packages; then osv_get_vulnerability for details of specific IDs.',
            'WHEN NOT': 'Parsing manifests/lockfiles, severity filtering, fixed/recommended versions in one shot -> osv_audit_dependencies (paid).',
            COST: 'Free. Direct HTTPS to api.osv.dev only (Google-run public API); no token, nothing sent to Fairquery or Apify. 20 s timeout.',
            RETURNS: 'Paged items {type:"package",ecosystem,name,version,vulnerable,vuln_count,vuln_ids[],osv_url} or {type:"error",code:INVALID_ECOSYSTEM}; meta.vulnerable_count. Tool errors: OSV_FETCH_FAILED (retryable).',
            BEHAVIOR: 'Read-only, no side effects, idempotent (results change only when OSV publishes advisories). Makes one network call to api.osv.dev (free, no key); typically <2 s, 20 s timeout. Max 200 packages per call.',
            PARAMETERS: 'packages = exact {ecosystem,name,version} entries (required, 1-200); limit = page size (default 100, max 200); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"packages":[{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]} -> vulnerable true, vuln_ids ["GHSA-35jh-r3h4-6jhm",...].',
        }),
        inputSchema: { packages: z.array(pkgSchema).min(1).max(200).describe('Required. 1-200 exact package versions. Example: [{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]'), limit: limitArg(100, 200), offset: offsetArg },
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
            COST: 'Free. Direct HTTPS to api.osv.dev only; no token. Max 25 IDs per call, 20 s timeout each.',
            RETURNS: 'Paged items {type:"vulnerability",id,summary,details,aliases,severity,affected,references,published,modified,osv_url} or {type:"error",code:VULN_NOT_FOUND|OSV_FETCH_FAILED,id,retryable}.',
            BEHAVIOR: 'Read-only, no side effects, idempotent. Makes one network call per ID to api.osv.dev (free, no key); typically <2 s, 20 s timeout. Max 25 IDs per call.',
            PARAMETERS: 'ids = advisory IDs such as GHSA-/CVE-/PYSEC- (required, 1-25); limit = page size (default 25, max 25); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"ids":["GHSA-35jh-r3h4-6jhm"]} -> lodash command injection, fixed in 4.17.21.',
        }),
        inputSchema: { ids: z.array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/)).min(1).max(25).describe('Required. 1-25 IDs (3-100 chars, letters/digits/.-_:), e.g. ["GHSA-35jh-r3h4-6jhm","PYSEC-2021-9","GO-2022-0969"]'), limit: limitArg(25, 25), offset: offsetArg },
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
            WHEN: 'Full project audits from a pasted manifest, CI-style reports, severity-filtered output.',
            'WHEN NOT': 'Quick checks of a few exact versions (osv_query_packages, free) or one advisory (osv_get_vulnerability, free).',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.osv_audit_dependencies} (+ $0.00005/run). Use minSeverity="HIGH" to cut vuln rows. lodash+django (2 pkgs, 41 vulns) ~ $0.12.`,
            RETURNS: 'Paged rows type="package" (vulnerable, vuln_count, max_severity, fixed_versions, recommended_version), type="vulnerability" (id, cve_ids, severity, cvss_score, fixed_versions, osv_url) or type="error". Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
            BEHAVIOR: 'Read-only, no side effects, idempotent. Makes network calls: runs an Apify Actor (querying OSV.dev) billed to your APIFY_TOKEN; latency seconds to minutes (300 s timeout). Up to 1000 packages or a 2,000,000-char manifest.',
            PARAMETERS: 'packages or manifestText = input (one required); manifestType = format, default auto-detect; minSeverity = only report at/above ALL|LOW|MEDIUM|HIGH|CRITICAL (default ALL); includeDevDependencies (default true); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"manifestText":"django==3.2.0\\nrequests==2.19.0","minSeverity":"HIGH"}',
        }),
        inputSchema: {
            packages: z.array(pkgSchema).max(1000).optional().describe('Up to 1000 exact versions. Optional if manifestText given'),
            manifestText: z.string().max(2_000_000).optional().describe('Raw package.json / package-lock.json / requirements.txt / go.mod content (<= 2,000,000 chars)'),
            manifestType: z.enum(['auto', 'package.json', 'package-lock.json', 'requirements.txt', 'go.mod']).default('auto').describe('Manifest format (default auto-detect)'),
            minSeverity: z.enum(['ALL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).default('ALL').describe('Only emit vulns at/above this severity (default ALL)'),
            includeDevDependencies: z.boolean().default(true).describe('Include dev dependencies (default true)'),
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
            'WHEN NOT': 'If you only need one check, call that tool directly (cheaper). Free pre-filter: email_check_syntax.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.trust_screen_lead}. 2 Actor runs per call. 100 full leads ~ $0.70. Takes ~15-45 s (sanctions list download).`,
            RETURNS: 'Paged items {type:"lead",ref,email,name,decision(pass|review|block),reasons[],email_verdict,email_reasons,did_you_mean,sanctions_status,sanctions_best_score,sanctions_matches[top 3]}; meta.summary counts by decision, meta.disclaimer. Partial failure: affected check shows "unavailable" and meta.errors lists codes. Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING.',
            BEHAVIOR: 'Read-only, no side effects (no email sent), idempotent. Makes network calls: runs the email and sanctions Apify Actors in parallel, billed to your APIFY_TOKEN; latency seconds to minutes (300 s timeout).',
            PARAMETERS: 'leads = {ref,email,name,country,entityType} records (required); minScore = sanctions fuzzy-match threshold 60-100 (default 88); allowFreeProviders = treat gmail.com etc. as valid, false for B2B (default true); limit = page size (default 100, max 1000); offset = items to skip for paging (default 0).',
            EXAMPLE: '{"leads":[{"ref":"L1","email":"cfo@acme.com","name":"Acme Trading LLC","country":"US"}]} -> {decision:"pass",email_verdict:"valid",sanctions_status:"no_match"}',
        }),
        inputSchema: {
            leads: z.array(z.object({
                ref: z.string().max(200).optional().describe('Your ID echoed back, e.g. "crm-123" (default = index)'),
                email: z.string().max(320).optional().describe('Lead email, e.g. "cfo@acme.com"'),
                name: z.string().max(300).optional().describe('Person or company name to sanctions-screen, e.g. "Acme Trading LLC"'),
                country: z.string().max(60).optional().describe('ISO-2 or country name to refine sanctions matches'),
                entityType: z.enum(['individual', 'entity', 'any']).optional().describe('Name type (default any)'),
            })).min(1).max(1000).describe('Required. 1-1000 leads; each needs email and/or name'),
            minScore: z.number().int().min(60).max(100).default(88).describe('Sanctions fuzzy threshold 60-100 (default 88)'),
            allowFreeProviders: z.boolean().default(true).describe('Default true; false marks gmail.com etc. as risky (B2B)'),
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
