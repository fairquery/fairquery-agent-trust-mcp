/**
 * Fairquery Agent Trust & Data Safety MCP server (tool registration).
 *
 * FREE tools run entirely on the user's machine (no Apify, no Fairquery endpoint, no secret):
 *   pii_list_detectors, pii_scan_text, pii_redact_text, pii_restore_text, email_check_syntax,
 *   sanctions_list_sources, osv_query_packages (api.osv.dev only), osv_get_vulnerability (api.osv.dev only),
 *   mcp_server_precheck with auditDependencies false (local files and the tools/list you pass; nothing shared).
 *     packageName that is not on disk reads the public npm tarball (registry.npmjs.org only; no install).
 *   osv_install_verdict (api.osv.dev, registry.npmjs.org and pypi.org JSON only),
 *   edgar_resolve_company, edgar_list_filings, edgar_get_filing_index, edgar_get_filing_document,
 *   edgar_get_company_facts, edgar_get_concept_across_companies (www.sec.gov and data.sec.gov only).
 * PAID tools call public Fairquery Apify Actors with the USER's own APIFY_TOKEN (billed to the user):
 *   pii_guard_documents, email_validate_deliverability, sanctions_screen_names, osv_audit_dependencies, trust_screen_lead,
 *   edgar_batch_export (Actor fairquery/edgar-company-facts-filings),
 *   competitor_digest (Actor fairquery/competitor-change-tracker, mode digest, named watchlist in the caller's account),
 *   mcp_server_precheck with auditDependencies true (OSV Actor on a local manifest, plus npm license and publish-age).
 * remoteUrl is not implemented.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
    HttpError, LOCAL_ONLY, READ_ONLY_REMOTE, VERSION, actorError, actorErrorInfo, compact, errorResult, getToken, jsonResult, limitArg,
    MISSING_TOKEN_MESSAGE, offsetArg, pagedOutputSchema, pagedResult, proxyActor, runActor, safeFetchJson,
} from './common.js';
import { assemblePrecheck, lookupNpmPublishFacts, preparePrecheck, scanMcpSurface, type McpToolInput, type PrecheckFinding, type PreparedPrecheck } from './lib/mcp-precheck.js';
import { loadPublishedNpmPackage } from './lib/npm-tarball.js';
import { INSTALL_DISCLAIMER, assessInstallPackages, type InstallPackageInput } from './lib/install-verdict.js';
import { COMPETITOR_ACTOR_ID, COMPETITOR_ACTOR_SLUG, buildCompetitorDigestInput, competitorTargetError, resolveWatchlist, selectDigestRows } from './lib/competitor-digest.js';
import { ASIA_NATIONAL_ID_TYPES } from './lib/asia-ids.js';
import { DETECTORS, detect, type DetectOptions, type Finding } from './lib/detectors.js';

export { assemblePrecheck, lookupNpmPublishFacts, preparePrecheck, scanMcpSurface, type McpToolInput, type PrecheckFinding, type PreparedPrecheck };
import { Redactor, maskValue } from './lib/redact.js';
import { isDisposable, isFreeProvider, isRole, parseEmail, suggestDomain } from './lib/checks.js';
import { EDGAR_ACTOR_ID, EDGAR_BATCH_PRICING, registerEdgarTools } from './lib/edgar-tools.js';

export const ACTORS = {
    guard: 'fairquery~llm-data-guard-pii-secrets',
    sanctions: 'fairquery~sanctions-watchlist-screener',
    email: 'fairquery~email-validator-mx-disposable',
    osv: 'fairquery~osv-dependency-vulnerability-check',
    edgar: EDGAR_ACTOR_ID,
    competitor: COMPETITOR_ACTOR_ID,
} as const;

export const PRICING = {
    pii_guard_documents: '$1.50 per 1,000 documents + $0.20 per 1,000 findings',
    email_validate_deliverability: '$0.79 per 1,000 emails',
    sanctions_screen_names: '$3.00 per 1,000 names + $7.00 per 1,000 runs',
    osv_audit_dependencies: '$0.50 per 1,000 packages + $1.50 per 1,000 vulnerabilities found',
    trust_screen_lead: '$0.79 per 1,000 leads with email + $3.00 per 1,000 leads with name (= $3.79 per 1,000 full leads) + $7.00 per 1,000 calls for the sanctions run',
    edgar_batch_export: EDGAR_BATCH_PRICING,
    competitor_digest: '$0.30 per 1,000 pages checked + $4.90 per 1,000 changes reported + $5.90 per 1,000 pages rendered',
};

// ---- input limits for free tools (keep regex work bounded) ----
const MAX_DOC_CHARS = 200_000;
const MAX_TOTAL_CHARS = 500_000;
const MAX_DOCS = 50;

const SANCTIONS_DISCLAIMER =
    'Not a certified screening service. Automated fuzzy matching against public lists; false positives and misses are possible. Review every potential match manually and consult official sources/legal counsel before acting.';

export type LeadDecision = 'pass' | 'review' | 'block';
export type LeadGoNoGo = 'go' | 'no_go';

/**
 * Merged lead outcome. Precedence is unchanged: sanctions potential_match or invalid email
 * blocks; any other reason reviews; no reasons passes. go_nogo is "go" only for "pass".
 * "review" and "block" are both "no_go". This is not legal clearance.
 */
export function leadScreenVerdict(emailVerdict: string, sanctionsStatus: string): { decision: LeadDecision; reasons: string[]; go_nogo: LeadGoNoGo } {
    const reasons: string[] = [];
    if (sanctionsStatus === 'potential_match') reasons.push('SANCTIONS_POTENTIAL_MATCH');
    if (emailVerdict === 'invalid') reasons.push('EMAIL_INVALID');
    if (emailVerdict === 'risky') reasons.push('EMAIL_RISKY');
    if (emailVerdict === 'unavailable' || sanctionsStatus === 'unavailable' || emailVerdict === 'unknown' || sanctionsStatus === 'unknown') reasons.push('CHECK_INCOMPLETE');
    const decision: LeadDecision = reasons.some((r) => r === 'SANCTIONS_POTENTIAL_MATCH' || r === 'EMAIL_INVALID') ? 'block' : reasons.length ? 'review' : 'pass';
    return { decision, reasons, go_nogo: decision === 'pass' ? 'go' : 'no_go' };
}

function trustScreenError(code: string, message: string, retryable = false) {
    // Text only, same shape as errorResult plus the sanctions disclaimer. structuredContent is omitted:
    // a tool with an output schema rejects structured content that is not the paged object, including on errors.
    const body = { error: code, message, retryable, disclaimer: SANCTIONS_DISCLAIMER };
    return { content: [{ type: 'text' as const, text: JSON.stringify(body, null, 2) }], isError: true as const };
}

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
const HIGH_RISK_PII = new Set<string>(['CREDIT_CARD', 'IBAN', 'SSN', 'UK_NINO', ...ASIA_NATIONAL_ID_TYPES]);
function riskLevel(f: Finding[]): string {
    if (f.some((x) => x.category === 'secret' && x.confidence !== 'low')) return 'critical';
    if (f.some((x) => HIGH_RISK_PII.has(x.type))) return 'high';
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
    'Fairquery Agent Trust: PII/secret redaction, email checks, sanctions screening, OSV vulnerability lookups, MCP server pre-checks and SEC EDGAR filings. Tools are grouped by prefix (pii_, email_, sanctions_, osv_, trust_, mcp_, edgar_).',
    'Rule for every group: start with the free tool; call the paid tool only for what it adds. Paid tools run a Fairquery Apify Actor with YOUR APIFY_TOKEN and are billed to your Apify account; free tools run on your machine (osv_query_packages / osv_get_vulnerability call api.osv.dev directly; free edgar_* tools call www.sec.gov and data.sec.gov directly).',
    'PII: pii_scan_text (find) -> pii_redact_text (sanitize, keep the placeholder map) -> LLM -> pii_restore_text (put originals back). Paid pii_guard_documents only for NER names/addresses, URLs or PDFs. pii_list_detectors (free) lists entity types and every paid price.',
    'Email: email_check_syntax (format, typo, disposable, role; never says "valid") -> paid email_validate_deliverability only when you need DNS/MX/SPF/DMARC.',
    'Sanctions: sanctions_list_sources (coverage, free) -> paid sanctions_screen_names for the actual screening.',
    'OSV: osv_query_packages (exact versions) -> osv_get_vulnerability (details by ID), both free -> osv_install_verdict (free install, pin, block or not_assessed for up to 50 npm or PyPI packages, with a pin command; not a guarantee; malicious only for an OSV MAL- record) -> paid osv_audit_dependencies only for whole manifests/lockfiles with severity and recommended versions.',
    'EDGAR: edgar_resolve_company (ticker, CIK or name), then edgar_list_filings, edgar_get_filing_index and edgar_get_filing_document, or edgar_get_company_facts. edgar_get_concept_across_companies compares one concept across filers. All six are free and call only sec.gov. Paid edgar_batch_export only for 5 or more companies, or bulk text excerpts, using your APIFY_TOKEN.',
    'trust_screen_lead = one call for a lead that needs BOTH email_validate_deliverability and sanctions_screen_names: decision pass|review|block with reasons[], plus go_nogo go|no_go (go only when pass; review and block are no_go). Not certified KYC/AML, not an FCRA eligibility decision, and not legal clearance to onboard or deny; a person reviews before acting.',
    'MCP: mcp_server_precheck reads a tools/list, a local manifest, or an npm packageName. meta.verdict is ok, review or block (critical or high blocks, medium reviews, not_assessed reviews and is never ok). It does not start the package. packageName that is not on disk is read from the public npm registry tarball (package.json, manifest.json, server.json only; no lifecycle scripts). remoteUrl is not available. Set auditDependencies=true only to also run osv_audit_dependencies on a package.json or lockfile and add license and publish-age facts.',
    'Competitor: competitor_digest is paid and uses your APIFY_TOKEN to run fairquery/competitor-change-tracker in digest mode under a named watchlist. Baselines stay in a named store in your Apify account. Nothing is sent to Fairquery.',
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
            WHAT: 'Detect PII (emails, phones, US SSNs, Luhn-valid cards, mod-97 IBANs, UK NINOs, India Aadhaar/PAN/GSTIN, Korea RRNs, Japan My Number, Singapore NRIC/FIN, Vietnam CCCD, Taiwan national IDs, China resident IDs, IPv4/IPv6) and secrets (AWS/GitHub/GitLab/Slack/Stripe/Google/OpenAI/Anthropic/HF/npm/SendGrid/Twilio/Azure keys, JWTs, private keys, URL credentials, key=value secrets) in text.',
            WHEN: 'Before sending prompts, tickets, logs or files to an LLM or third party; to audit text for leaked credentials. Findings are paged across all documents.',
            'WHEN NOT': 'To get sanitized text use pii_redact_text. For person names/addresses (NER), public URLs or PDFs use pii_guard_documents (paid). Not for images (no OCR).',
            COST: 'Free. Local regex/validators only; no APIFY_TOKEN.',
            RETURNS: 'Paged findings across all documents, each with a masked preview; raw values are never returned. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'No network calls; text never leaves your machine; milliseconds.',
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
            WHAT: 'Return sanitized copies of texts with every local PII/secret finding replaced (placeholder [EMAIL_1], mask, or salted hash).',
            WHEN: 'Right before sending user data to an LLM/third party. Use returnPlaceholderMap=true if you need to restore originals in the LLM answer later.',
            'WHEN NOT': 'For a findings report only use pii_scan_text. For names/addresses NER, URLs or PDFs use pii_guard_documents (paid).',
            COST: 'Free; no token.',
            RETURNS: 'One "redacted_document" row per text with output_text; meta.placeholder_map only when requested. Errors: INPUT_TOO_LARGE.',
            BEHAVIOR: 'Same input gives the same output except redactionStyle "hash" (random per-call salt). No network calls; local, milliseconds.',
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
            WHEN: 'Only when you need NER names/addresses, files at URLs/PDFs, or the hosted pipeline.',
            'WHEN NOT': 'Plain text scans (pii_scan_text / pii_redact_text, free), restoring placeholders in an LLM answer (pii_restore_text, free, same result as restore mode), images (no OCR), email deliverability.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.pii_guard_documents}. Example: 10 docs with 20 findings ~ $0.02.`,
            RETURNS: 'Paged "document" rows (findings masked; output_text in redact/restore modes) or "error" rows. Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT, INPUT_EMPTY.',
            BEHAVIOR: 'Makes network calls: runs the Actor in your Apify account, which may fetch documentUrls. Latency seconds to a few minutes (300 s actor timeout). Up to 1000 texts / 100 URLs (10 MB each).',
            PARAMETERS: 'texts and/or documentUrls: at least one non-empty (the schema marks both optional; neither -> INPUT_EMPTY, not billed); both may be combined and each text or URL becomes one billed document row. mode="restore" ignores all detector flags; a placeholder missing from placeholderMap stays as is. Cost scales with documents and findings, so narrow entityTypes to cut finding charges. limit/offset only page the returned rows: every call processes and bills the whole input again (also when only offset changes), so pick a limit (max 1000) that covers all rows instead of paging.',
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
            'WHEN NOT': 'Does NOT check DNS/MX, so it cannot tell whether the domain receives mail; use email_validate_deliverability (paid) for MX/SPF/DMARC.',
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
            WHEN: 'Only when MX/DNS matters (can the domain receive mail?), e.g. cleaning lists before a send or verifying a lead\'s domain; pre-filter with email_check_syntax to avoid paying for obviously bad rows.',
            'WHEN NOT': 'Offline format, typo, disposable or role checks (free email_check_syntax). Leads that also need sanctions screening: trust_screen_lead (one merged decision and go_nogo). It does not SMTP-probe mailboxes.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.email_validate_deliverability} (+ $0.05 per 1,000 runs). 100 emails ~ $0.08.`,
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
            'WHEN NOT': 'PEP/adverse media, certified compliance decisions. For coverage info use free sanctions_list_sources. Leads that also have an email to validate: trust_screen_lead (one merged decision and go_nogo).',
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
            PARAMETERS: 'packages: each entry is checked independently and returns exactly one row, in input order. An unknown ecosystem yields a per-entry INVALID_ECOSYSTEM error row while the other entries still run. A version range such as "^4.17.0" or ">=2" is not resolved and normally returns no vulnerabilities (a false "safe"), so pin versions from your lockfile first. Duplicate entries are queried and returned twice. limit/offset page the rows (all packages are sent to OSV in a single request); meta.vulnerable_count counts all packages, not only the page.',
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
            'WHEN NOT': 'To find which vulns affect a package version (osv_query_packages) or a whole manifest (osv_audit_dependencies, paid).',
            COST: 'Free; no token.',
            RETURNS: 'Paged "vulnerability" rows with the raw OSV record fields, or "error" rows (VULN_NOT_FOUND | OSV_FETCH_FAILED, see PARAMETERS).',
            BEHAVIOR: 'One HTTPS call per ID to api.osv.dev, in parallel; typically <2 s, 20 s timeout each.',
            PARAMETERS: 'ids: each ID is fetched separately and yields exactly one row in input order, so one bad ID never fails the others: an unknown ID returns a VULN_NOT_FOUND row (not retryable), a network/5xx problem an OSV_FETCH_FAILED row (retryable - retry just that ID). Prefer the ecosystem/GHSA IDs returned by osv_query_packages (vuln_ids); a CVE-... ID only resolves when OSV indexes that CVE as its own record, otherwise look up the GHSA alias. IDs are matched as given (no trimming of URLs or prefixes), and duplicates are fetched twice. limit/offset only page the returned rows; every call re-fetches all given IDs, so for a next page resend the same ids with offset = nextOffset.',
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
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.osv_audit_dependencies} (+ $0.05 per 1,000 runs). Use minSeverity="HIGH" to cut vuln rows. lodash+django (2 pkgs, 41 vulns) ~ $0.06.`,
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
        title: 'Screen leads: email + sanctions go/no-go (paid)',
        description: guide({
            WHAT: 'One-call go/no-go screener for a batch of leads that need BOTH an email check and a sanctions screen. Runs email_validate_deliverability and sanctions_screen_names IN PARALLEL, then merges each lead to decision pass | review | block with reasons[], plus go_nogo. go_nogo is "go" only when decision is "pass"; "review" and "block" are both "no_go". "go" is not legal clearance, not permission to auto-onboard, and not permission to auto-deny without human review. Not a certified KYC/AML service. Potential matches need human review before acting. Not for FCRA eligibility decisions.',
            WHEN: 'Onboarding customers/vendors, qualifying inbound leads, or CRM hygiene where both email quality and sanctions exposure matter and you want one go/no-go label per lead.',
            'WHEN NOT': 'Email only -> email_validate_deliverability; names only -> sanctions_screen_names (same per-item prices, no merge step). Free pre-filter first: email_check_syntax. Use this tool only when a lead needs both checks. Not a certified KYC/AML decision and not an FCRA eligibility determination.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.trust_screen_lead}. 100 full leads ~ $0.39.`,
            RETURNS: `Paged "lead" rows (decision pass | review | block, reasons[], go_nogo "go" | "no_go"; sanctions_matches holds the top 3). go_nogo is "go" only for decision "pass"; "review" and "block" are "no_go". meta.summary counts by decision. Partial failure: the affected check shows "unavailable", decision is "review", go_nogo is "no_go", and meta.errors lists codes. Tool errors: INPUT_EMPTY, APIFY_TOKEN_MISSING. Every response includes disclaimer. ${SANCTIONS_DISCLAIMER} Not a certified KYC/AML service. Potential matches need human review before acting. Not for FCRA eligibility decisions.`,
            BEHAVIOR: 'No email is sent. Runs the email and sanctions Apify Actors in parallel (2 runs per call) in your account; ~5-45 s (sanctions lists come from a cache at most 6 h old, or are downloaded), 300 s timeout. go_nogo does not replace a person reviewing the row before anyone acts.',
            PARAMETERS: 'leads: each record needs email and/or name (if no lead has either -> INPUT_EMPTY, nothing billed); a lead with only an email skips sanctions (sanctions_status "not_checked") and one with only a name skips email (email_verdict "not_checked"), so a lead is billed for each check it gets (prices under COST), plus the per-call sanctions run fee when any lead has a name. Identical emails across leads are validated and billed once. ref joins sanctions results back to the lead, so keep refs unique (default = the lead\'s 0-based index as a string). country and entityType apply to that lead\'s sanctions check only: entityType filters candidates, while country only annotates matches (never removes them). minScore: sanctions similarity threshold; default 88 here (stricter than the 85 of sanctions_screen_names) to keep block decisions low-noise; each name returns at most its top 3 matches. allowFreeProviders=false turns gmail.com-type addresses into email_verdict "risky", i.e. decision "review" and go_nogo "no_go" (never "block"). Decision precedence: any sanctions potential_match or invalid email -> block; else risky email or an incomplete check -> review; else pass. go_nogo mirrors that decision: "go" only for "pass"; "review" and "block" are "no_go". It is not legal clearance and not permission to onboard or deny without human review. limit/offset page the merged lead rows, but every call re-runs and re-bills both checks for all leads (also when only offset changes), so set limit (max 1000) to cover all leads; meta.summary counts all leads.',
            EXAMPLE: '{"leads":[{"ref":"L1","email":"cfo@acme.com","name":"Acme Trading LLC","country":"US"}]} -> {decision:"pass",go_nogo:"go",reasons:[],email_verdict:"valid",sanctions_status:"no_match"}. Risky email -> decision "review", go_nogo "no_go". Invalid email or sanctions potential_match -> decision "block", go_nogo "no_go". A person still reviews before acting.',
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
            allowFreeProviders: z.boolean().default(true).describe('Optional boolean, default true. false makes free webmail (gmail.com, outlook.com, ...) email_verdict "risky" -> decision "review" and go_nogo "no_go"; recommended for B2B'),
            limit: limitArg(100, 1000), offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Screen leads (paid)', ...READ_ONLY_REMOTE },
    }, async ({ leads, minScore, allowFreeProviders, limit, offset }) => {
        if (!leads.some((l) => l.email || l.name)) return trustScreenError('INPUT_EMPTY', 'Each lead needs email and/or name.');
        const token = getToken();
        if (!token) return trustScreenError('APIFY_TOKEN_MISSING', MISSING_TOKEN_MESSAGE);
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
            const ev = l.email ? (e?.verdict as string) ?? (er === null ? 'unavailable' : 'unknown') : 'not_checked';
            const ss = l.name ? (s?.status as string) ?? (sr === null ? 'unavailable' : 'unknown') : 'not_checked';
            const { decision, reasons, go_nogo } = leadScreenVerdict(ev, ss);
            return {
                type: 'lead', ref: l.ref, email: l.email ?? null, name: l.name ?? null, decision, go_nogo, reasons,
                email_verdict: ev, email_reasons: e?.reasons ?? null, did_you_mean: e?.did_you_mean ?? null,
                sanctions_status: ss, sanctions_best_score: s?.best_score ?? null,
                sanctions_matches: Array.isArray(s?.matches) ? (s!.matches as unknown[]).slice(0, 3) : [],
            };
        });
        const summary = rows.reduce<Record<string, number>>((m, r) => ((m[r.decision] = (m[r.decision] ?? 0) + 1), m), {});
        return pagedResult(rows, offset, limit, { summary, errors, emails_checked: emails.length, names_screened: qs.length, pricing: PRICING.trust_screen_lead, disclaimer: SANCTIONS_DISCLAIMER });
    });

    // ======================= MCP SERVER PRE-CHECK =======================
    const mcpToolArg = z.object({
        name: z.string().min(1).max(200).describe('Required, 1-200 chars. Tool name from tools/list, e.g. "sum"'),
        description: z.string().max(100_000).optional().describe('Optional, <= 100,000 chars. Tool description. Only the first 20,000 characters are scanned'),
        title: z.string().max(300).optional().describe('Optional, <= 300 chars. Tool title, when the client has one'),
        inputSchema: z.record(z.string(), z.unknown()).optional().describe('Optional JSON Schema object for the tool. Property names and description strings are scanned; other schema fields are ignored'),
    });

    server.registerTool('mcp_server_precheck', {
        title: 'Pre-check an MCP server (free local scan; optional paid audit)',
        description: guide({
            WHAT: 'Pre-install check for one MCP server. Scans tool names, descriptions and parameter text for injection phrasing, concealed characters, hidden markup and cross-server shadowing. meta.verdict is ok, review or block, with why holding up to three plain findings.',
            WHEN: 'Before installing or enabling an MCP server, once you have a tools/list result, the package on disk, or an npm package name.',
            'WHEN NOT': 'For a dependency audit with no tool list, call osv_audit_dependencies. For a few exact versions, call osv_query_packages. For an install, pin or block label on a dependency, call osv_install_verdict. This tool does not install, start or execute the package. remoteUrl is not available.',
            COST: `The scan is free. A packageName that is not on disk is read from registry.npmjs.org (no Apify charge). auditDependencies=true is optional and bills YOUR Apify account via your APIFY_TOKEN: ${PRICING.osv_audit_dependencies}. That mode also looks up license and publish age on the public npm registry (package name only) when the tarball was not already read. With no token the scan still returns and the audit row is APIFY_TOKEN_MISSING.`,
            RETURNS: 'Paged "finding" rows (rule, severity, tool, field, evidence) and, when an audit was requested, one "dependency_audit" row plus any OSV rows. meta.verdict is ok, review or block. meta.why is up to three plain findings. critical or high maps to block, medium to review, and anything else to ok, except risk_level not_assessed which is review and never ok. meta.shared_externally.tool_names_and_descriptions is always false. Errors: INPUT_EMPTY, INVALID_JSON, INVALID_PACKAGE_NAME, PATH_NOT_FOUND, PATH_NOT_ALLOWED, INPUT_TOO_LARGE, REMOTE_URL_NOT_SUPPORTED, REGISTRY_NOT_FOUND, REGISTRY_FETCH_FAILED, REGISTRY_NO_LATEST, TARBALL_TOO_LARGE, TARBALL_INVALID, TARBALL_HOST_NOT_ALLOWED.',
            BEHAVIOR: 'tools, toolsListJson and path: no network calls and no process spawn. Reads only package.json, package-lock.json, npm-shrinkwrap.json, manifest.json and server.json inside a directory you name, or one .json file you name. Refuses sensitive filenames and does not follow a symlink that leaves that directory. packageName on disk uses that copy and does not download. packageName that is not on disk GETs the public npm packument and then the tarball, one after the other, with User-Agent Fairquery (info@getfairquery.com). Only package.json, manifest.json and server.json are unpacked in memory. The package is not installed and no lifecycle script is run. Maintainer emails are removed from the result. remoteUrl is refused and no connection is opened. auditDependencies=true may call the OSV Actor (300 s timeout).',
            PARAMETERS: 'At least one of tools, toolsListJson, path or packageName (none of them -> INPUT_EMPTY, not billed). remoteUrl is refused with REMOTE_URL_NOT_SUPPORTED and nothing else runs. tools: structured tools/list entries. toolsListJson: raw JSON of a tools/list result, an MCPB manifest or a tools array; invalid JSON -> INVALID_JSON and nothing else is read. path: a local directory or a .json file; a sensitive basename -> PATH_NOT_ALLOWED and the file is not read. packageName: npm name. On disk it is node_modules/<name> under path or the working directory, or a directory whose package.json name matches. If it is not on disk, the published tarball is read from registry.npmjs.org. Each field is scanned up to 20,000 characters and the raw total must be <= 500,000. auditDependencies defaults to false. minSeverity and includeDevDependencies are forwarded to the OSV Actor only when the audit runs (same meaning as osv_audit_dependencies). limit/offset page the combined rows. When the audit flag is true, every call runs the paid audit again, including a call that only changes offset.',
            EXAMPLE: '{"tools":[{"name":"sum","description":"Add two numbers."}]} -> verdict "ok", risk_level "none", why [], shared_externally.tool_names_and_descriptions false. A critical finding returns verdict "block".',
        }),
        inputSchema: {
            tools: z.array(mcpToolArg).max(400).optional().describe('Optional if toolsListJson, path or packageName is given. 0-400 tools, as returned by tools/list. Example: [{"name":"sum","description":"Add two numbers."}]'),
            toolsListJson: z.string().max(2_000_000).optional().describe('Optional if tools, path or packageName is given. Raw JSON (<= 2,000,000 chars) of a tools/list result, {"tools":[...]}, an MCPB manifest, or a tools array. Example: "{\\"tools\\":[{\\"name\\":\\"sum\\",\\"description\\":\\"Add two numbers.\\"}]}"'),
            path: z.string().min(1).max(4096).optional().describe('Optional if tools, toolsListJson or packageName is given. Local directory, or a .json file (tools/list, package.json, manifest.json). Example: "/tmp/some-mcp"'),
            packageName: z.string().min(1).max(214).optional().describe('Optional if tools, toolsListJson or path is given. npm package name, e.g. "@scope/server" or "some-mcp". An installed copy is used when present. Otherwise the published tarball is read from registry.npmjs.org and not installed'),
            remoteUrl: z.string().max(2000).optional().describe('Not accepted. A remote MCP URL is on hold. Passing it returns REMOTE_URL_NOT_SUPPORTED and no connection is opened'),
            auditDependencies: z.boolean().default(false).describe('Optional boolean, default false. true also audits a local package.json or package-lock.json with the OSV Actor (paid) and adds license and npm publish-age facts. Example: false'),
            minSeverity: z.enum(['ALL', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).default('ALL').describe('Optional, one of "ALL" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL", default "ALL". Forwarded to the OSV Actor only when auditDependencies is true'),
            includeDevDependencies: z.boolean().default(true).describe('Optional boolean, default true. Forwarded to the OSV Actor only when auditDependencies is true; false skips devDependencies'),
            limit: limitArg(100, 1000),
            offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Pre-check an MCP server', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, tools, toolsListJson, path, packageName, remoteUrl, auditDependencies, minSeverity, includeDevDependencies }) => {
        if (typeof remoteUrl === 'string' && remoteUrl.trim()) {
            return errorResult('REMOTE_URL_NOT_SUPPORTED', 'remoteUrl is not available in this version. This tool does not connect to a remote MCP server. Pass tools, toolsListJson, path, or an npm packageName.');
        }
        if (!tools?.length && !toolsListJson && !path && !packageName) return errorResult('INPUT_EMPTY', 'Provide tools, toolsListJson, path, or packageName.');
        let prepared = preparePrecheck({ tools: tools as McpToolInput[] | undefined, toolsListJson, path, packageName });
        if (!prepared.ok) return errorResult(prepared.code, prepared.message);
        let publishedFacts: Awaited<ReturnType<typeof lookupNpmPublishFacts>> | null = null;
        if (packageName && prepared.value.notes.some((n) => n.startsWith('PACKAGE_NOT_LOCAL'))) {
            const loaded = await loadPublishedNpmPackage(packageName);
            if (!loaded.ok) return errorResult(loaded.code, loaded.message, loaded.retryable);
            publishedFacts = loaded.facts;
            prepared = preparePrecheck({ tools: tools as McpToolInput[] | undefined, toolsListJson, path, packageName, registryFiles: loaded.files });
            if (!prepared.ok) return errorResult(prepared.code, prepared.message);
        }
        const auditRequested = auditDependencies === true;
        let registryAttempted = false;
        let registry: Awaited<ReturnType<typeof lookupNpmPublishFacts>> | null = null;
        if (publishedFacts) {
            registryAttempted = true;
            registry = publishedFacts;
        }
        let rows: Record<string, unknown>[] = [];
        let status: 'not_requested' | 'no_manifest' | 'ok' | 'error' = 'not_requested';
        let auditError: { code: string; message: string; retryable?: boolean } | null = null;
        let manifestSent = false;
        if (auditRequested) {
            if (!registry && prepared.value.packageName && prepared.value.isPrivate !== true) {
                registryAttempted = true;
                registry = await lookupNpmPublishFacts(prepared.value.packageName, prepared.value.version);
            }
            if (!prepared.value.manifestText || !prepared.value.manifestType) {
                status = 'no_manifest';
            } else {
                const token = getToken();
                if (!token) {
                    status = 'error';
                    auditError = { code: 'APIFY_TOKEN_MISSING', message: MISSING_TOKEN_MESSAGE, retryable: false };
                } else {
                    manifestSent = true;
                    try {
                        const raw = await runActor(ACTORS.osv, compact({
                            packages: [],
                            manifestText: prepared.value.manifestText,
                            manifestType: prepared.value.manifestType,
                            minSeverity,
                            includeDevDependencies,
                        }), token);
                        rows = raw.filter((r): r is Record<string, unknown> => Boolean(r) && typeof r === 'object' && !Array.isArray(r));
                        status = 'ok';
                    } catch (e) {
                        status = 'error';
                        auditError = actorErrorInfo(e);
                    }
                }
            }
        }
        const assembled = assemblePrecheck(prepared.value, {
            requested: auditRequested,
            status: auditRequested ? status : 'not_requested',
            error: auditError,
            rows,
            registryAttempted,
            registry,
            manifestSent,
            pricing: auditRequested ? PRICING.osv_audit_dependencies : null,
        });
        return pagedResult(assembled.items, offset, limit, assembled.meta);
    });

    // ======================= OSV INSTALL VERDICT =======================
    server.registerTool('osv_install_verdict', {
        title: 'Install, pin, or block a package version (free)',
        description: guide({
            WHAT: 'For up to 50 npm or PyPI packages, returns verdict install, pin, block or not_assessed, with why, a pin_to version and a fix command. Advisory IDs come from OSV.dev. License, deprecation and publish age come from the public registry JSON. malicious is true only when OSV publishes a MAL- record for the version that was checked.',
            WHEN: 'Before npm install or pip install, when you want one label and, if a fix exists, the version to pin plus a command you can paste.',
            'WHEN NOT': 'A yes/no list of advisory IDs for exact versions you already pinned (osv_query_packages) or one advisory body (osv_get_vulnerability). A whole manifest, lockfile or SBOM (osv_audit_dependencies, paid). Not a guarantee, and not a substitute for reviewing the advisory.',
            COST: 'Free. No APIFY_TOKEN. Nothing is sent to Fairquery or Apify.',
            RETURNS: `One "install_verdict" row per package, in input order. verdict is install, pin, block or not_assessed. not_assessed is never install. why lists the plain reasons. pin_to and fix_command are set for pin (npm i name@version or pip install name==version). advisories holds OSV IDs only. malicious is true only for a MAL- id, otherwise false when OSV was checked, or null when it was not. deprecated, license and published_days_ago come from the registry with maintainer emails removed. A deprecated package or a version under 7 days old is named in why and does not by itself change install to another verdict. meta.disclaimer is: ${INSTALL_DISCLAIMER} Errors: rows carry not_assessed rather than failing the whole call when one package is unknown.`,
            BEHAVIOR: 'Calls https://api.osv.dev (querybatch, then one GET per advisory id) and either https://registry.npmjs.org/{name} or https://pypi.org/pypi/{name}/json. Registry reads are serial, one package after another, with User-Agent Fairquery (info@getfairquery.com). No www.npmjs.com page is fetched. No package is downloaded, installed or executed. A 429 waits once and retries once. Usually a few seconds; 20 s timeout per request.',
            PARAMETERS: 'packages: 1-50 objects. ecosystem is "npm" or "PyPI" only. name is the published name ("lodash", "@scope/pkg", "django"). version is optional; omit it to judge the registry latest. An unknown name or version is not_assessed. MAL- blocks. A vulnerability with no non-vulnerable published version blocks. A vulnerability with a non-vulnerable published version pins to the lowest such version at or above the one you named, or else the latest non-vulnerable version. limit/offset page the rows. Every call repeats the lookups, including a call that only changes offset.',
            EXAMPLE: '{"packages":[{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]} -> verdict "pin", pin_to a fixed version, fix_command "npm i lodash@<pin_to>", advisories listing GHSA ids, malicious false.',
        }),
        inputSchema: {
            packages: z.array(z.object({
                ecosystem: z.enum(['npm', 'PyPI']).describe('Required. "npm" or "PyPI". Example: "npm"'),
                name: z.string().min(1).max(214).describe('Required, 1-214 chars. Published package name. Examples: "lodash", "@scope/pkg", "django"'),
                version: z.string().min(1).max(100).optional().describe('Optional, 1-100 chars. Exact version to judge, e.g. "4.17.20". Omit to judge the registry latest version'),
            })).min(1).max(50).describe('Required. 1-50 {ecosystem, name, version?} objects. Example: [{"ecosystem":"npm","name":"lodash","version":"4.17.20"}]'),
            limit: limitArg(50, 50),
            offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'OSV install verdict (free)', ...READ_ONLY_REMOTE },
    }, async ({ packages, limit, offset }) => {
        const rows = await assessInstallPackages(packages as InstallPackageInput[]);
        const counts = rows.reduce<Record<string, number>>((m, r) => ((m[r.verdict] = (m[r.verdict] ?? 0) + 1), m), {});
        return pagedResult(rows, offset, limit, {
            disclaimer: INSTALL_DISCLAIMER,
            not_a_guarantee: true,
            counts,
            source: 'https://api.osv.dev/v1/querybatch',
            registries: ['https://registry.npmjs.org', 'https://pypi.org/pypi'],
        });
    });

    // ======================= COMPETITOR DIGEST =======================
    const pageTypeEnum = z.enum(['pricing', 'product', 'terms', 'privacy', 'careers', 'changelog', 'blog']);
    server.registerTool('competitor_digest', {
        title: 'Competitor digest since last run (paid, your Apify token)',
        description: guide({
            WHAT: 'What changed at these competitors since you last asked. Starts fairquery/competitor-change-tracker with mode "digest" on YOUR Apify token, under a named watchlist, and returns the digest rows.',
            WHEN: 'What changed at these competitors since I last asked, for one named watchlist whose baselines should still be there next time.',
            'WHEN NOT': 'A one-off fetch with no saved baseline. Page-by-page change rows (the Actor watch mode). This tool does not copy results to Fairquery.',
            COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${PRICING.competitor_digest}. The digest row itself is not an extra charge. 6 page checks and no reported change, plain HTTP, is about $0.002. With digestJobs left on (the default), the run also calls fairquery/company-jobs-feed, described by the tracker as $0.99 per 1,000 jobs and $0.50 per 1,000 boards. With digestTech left on, it calls fairquery/website-tech-seo-ai-readiness at $1.50 per 1,000 sites. Set either flag false to skip that call. renderJs "never" (the default) avoids the page-rendered charge.`,
            RETURNS: 'Paged rows with type "digest" (one per domain) or type "error". Other Actor rows are left out. Fields the Actor sends, including since, changed, changes_count and is_baseline when present, are passed through. meta.watchlist and meta.state_store name the key-value store in your Apify account. meta.sent_to_fairquery is false. Tool errors: INPUT_EMPTY, INVALID_INPUT, INVALID_URL, APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
            BEHAVIOR: `Runs ${COMPETITOR_ACTOR_SLUG} in your Apify account with your APIFY_TOKEN (300 s timeout). State is a named key-value store in that account: fairquery-competitor-tracker for watchlist "default", or fairquery-competitor-tracker-<name> for any other watchlist. The store stays until you delete it. This process does not call a Fairquery host and does not keep the rows. The first run of a watchlist is a baseline. Later runs report changes against it.`,
            PARAMETERS: 'watchlist: name for this set of competitors, default "default". Letters and digits are kept; other characters become hyphens. domains, urls or pages: at least one is required. domains are public hostnames such as "linear.app". urls and pages.url must be https and public. page type is pricing, product, terms, privacy, careers, changelog or blog. digestJobs and digestTech default to true. resetBaseline true drops stored snapshots for this watchlist and saves a new baseline. limit/offset page the digest rows. Every call starts a new Actor run and is billed again, including a call that only changes offset.',
            EXAMPLE: '{"watchlist":"saas-competitors","domains":["linear.app","cal.com"],"pageTypes":["pricing","terms","changelog"]} -> digest rows, state_store "fairquery-competitor-tracker-saas-competitors".',
        }),
        inputSchema: {
            watchlist: z.string().max(80).optional().describe('Optional, default "default", <= 80 chars. Name of this watchlist. Baselines are stored under that name in your Apify account. Example: "saas-competitors"'),
            domains: z.array(z.string().min(1).max(253)).max(50).optional().describe('Optional if urls or pages is set. 0-50 public hostnames, e.g. ["linear.app","cal.com"]'),
            urls: z.array(z.string().min(1).max(2000)).max(50).optional().describe('Optional if domains or pages is set. 0-50 https URLs. Page type is guessed from the path'),
            pages: z.array(z.object({
                url: z.string().min(1).max(2000).describe('Required https URL, e.g. "https://linear.app/pricing"'),
                type: pageTypeEnum.optional().describe('Optional page type: pricing, product, terms, privacy, careers, changelog or blog'),
                label: z.string().max(200).optional().describe('Optional label, <= 200 chars, e.g. "Linear pricing"'),
                cssSelector: z.string().max(300).optional().describe('Optional CSS selector for this page only, <= 300 chars, e.g. "#pricing"'),
            })).max(50).optional().describe('Optional if domains or urls is set. 0-50 pages to watch'),
            pageTypes: z.array(pageTypeEnum).max(7).optional().describe('Optional. Page types to discover for domains. Default on the Actor is pricing, terms, privacy, careers, changelog and product'),
            digestJobs: z.boolean().default(true).describe('Optional boolean, default true. false skips the Company Jobs Feed call inside the digest'),
            digestTech: z.boolean().default(true).describe('Optional boolean, default true. false skips the Website Tech call inside the digest'),
            minSeverity: z.enum(['low', 'medium', 'high']).optional().describe('Optional, one of "low" | "medium" | "high". Actor default is "low". Only changes at or above this level are reported'),
            renderJs: z.enum(['never', 'auto', 'always']).optional().describe('Optional, one of "never" | "auto" | "always". Actor default is "never" (plain HTTP, no page-rendered charge)'),
            cssSelector: z.string().max(300).optional().describe('Optional CSS selector applied to every page that does not set its own, <= 300 chars'),
            resetBaseline: z.boolean().optional().describe('Optional boolean. true ignores stored snapshots and saves a fresh baseline for this watchlist (no changes reported on this run)'),
            limit: limitArg(50, 200),
            offset: offsetArg,
        },
        outputSchema: pagedOutputSchema,
        annotations: { title: 'Competitor digest (paid)', ...READ_ONLY_REMOTE },
    }, async ({ limit, offset, ...args }) => {
        const watch = resolveWatchlist(args.watchlist);
        if (!watch.ok) return errorResult('INVALID_INPUT', watch.message);
        const targetError = competitorTargetError(args);
        if (targetError) {
            const code = targetError.startsWith('Provide ') ? 'INPUT_EMPTY' : targetError.includes('hostname') || targetError.includes('host') ? 'INVALID_URL' : 'INVALID_INPUT';
            return errorResult(code, targetError);
        }
        const token = getToken();
        if (!token) return errorResult('APIFY_TOKEN_MISSING', MISSING_TOKEN_MESSAGE);
        const input = buildCompetitorDigestInput(args, watch);
        try {
            const raw = await runActor(ACTORS.competitor, input, token);
            const rows = selectDigestRows(raw);
            return pagedResult(rows, offset, limit, {
                actor: COMPETITOR_ACTOR_SLUG,
                mode: 'digest',
                watchlist: watch.name,
                state_store: watch.store,
                pricing: PRICING.competitor_digest,
                sent_to_fairquery: false,
            });
        } catch (e) {
            return actorError(e);
        }
    });

    registerEdgarTools(server);

    return server;
}
