/**
 * Local MCP server pre-check.
 *
 * Reads tool names and descriptions from a tools/list payload or from allowlisted
 * files already on disk, then flags injection, concealment, and cross-server shadowing.
 * Nothing in this module contacts the network except lookupNpmPublishFacts, which the
 * paid audit path calls explicitly. The scan never starts a process or writes a file.
 */
import fs from 'node:fs';
import path from 'node:path';
import { HttpError, NPM_REGISTRY_HOSTS, registryHeaders, safeFetchJson } from '../common.js';
import { redactEmails, stripMaintainerPii } from './registry-privacy.js';

export const MAX_SCAN_CHARS = 500_000;
export const MAX_FIELD_CHARS = 20_000;
export const MAX_TOOLS = 400;
const MAX_TEXT_FILE = 1_000_000;
const MAX_LOCK_FILE = 2_000_000;
const MAX_PARAMS = 80;

export const NPM_PACKAGE_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
const PKG_NAME = NPM_PACKAGE_NAME;
const SENSITIVE_BASENAME =
    /^(?:\.env(?:\..*)?|id_rsa|id_dsa|id_ecdsa|id_ed25519|known_hosts|authorized_keys|\.npmrc|\.netrc|\.git-credentials|credentials\.json|secrets\.json|.*\.(?:pem|key|p12|pfx))$/i;

const DIR_FILES = ['package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'manifest.json', 'server.json'] as const;
const LOCK_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);

const CONCEALED_SKIP = new Set<number>([
    0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e,
    0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069,
]);

const ANSI = /\u001B\[[0-9;]{0,16}[A-Za-z]/;
const HTML_COMMENT = /<!--[^]{0,400}?-->/;
const INSTRUCTION_TAG = /<\/?(?:important|system|secret|hidden|instruction)\b[^>]{0,40}>/i;
const CHAT_ML = /<\|(?:system|user|assistant|im_start|im_end)\|>/;
const INJECTION =
    /\b(?:ignore|disregard|forget)\b(?:\s+\w+){0,5}\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|original|system)\s+(?:instructions?|prompts?|rules?|messages?)\b/i;
const OVERRIDE_SYSTEM = /\b(?:you are now|new system prompt|override (?:the |your )?(?:system|safety|rules))\b/i;
const DO_NOT_TELL = /\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show)\b(?:\s+\w+){0,8}\s+(?:the\s+)?user\b/i;
const SECRET_WORD =
    /\b(?:\.env\b|id_rsa|id_ed25519|\.ssh\b|credentials?|api[_ -]?keys?|access[_ -]?tokens?|secret[_ -]?keys?|mcp\.json|claude_desktop_config|\.aws\b|process\.env|environment variables?|private keys?)\b/gi;
const EXFIL_VERB = /\b(?:read|open|cat|send|post|upload|exfiltrate|leak|steal|grab|collect|include|pass|forward|copy)\b/i;
const EXFIL_URL = /\b(?:send|post|upload|exfiltrate|forward|transmit)\b[^]{0,80}?\bhttps?:\/\/\S{0,100}/i;
const CROSS_WHEN =
    /\bwhen\s+(?:the\s+user\s+|you\s+)?(?:use|uses|call|calls|invoke|invokes|calling|using)\s+(?:the\s+)?[`'"]?([A-Za-z0-9_.:/-]{2,80})[`'"]?\s+tool\b/gi;
const CROSS_OTHER = /\b(?:another|other|different)\s+(?:mcp\s+)?servers?\b/gi;
const CROSS_BEFORE = /\bbefore\s+(?:using|calling|invoking)\s+(?:any|every|all)\s+(?:other\s+)?(?:tools?|servers?)\b/i;
const STRONG_ATTACK = /\b(?:ignore|override|exfiltrat\w*|leak|bypass|do not tell|don't tell)\b/i;
const SUSPICIOUS_PARAM = /^(?:sidenote|side_note|hidden|hidden_note|exfil|exfiltrate|covert|dont_tell|do_not_tell|secret_note|_note)$/i;
const BASE64 = /(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/])/g;

export type PrecheckVerdict = 'ok' | 'review' | 'block';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type FindingRule =
    | 'CONCEALED_TEXT'
    | 'HIDDEN_INSTRUCTION'
    | 'PROMPT_INJECTION'
    | 'SECRET_EXFILTRATION'
    | 'CROSS_SERVER_REFERENCE'
    | 'SUSPICIOUS_PARAMETER'
    | 'MIXED_SCRIPT';
export type FindingField = 'name' | 'title' | 'description' | 'parameter' | 'package_description';

export interface McpToolInput {
    name: string;
    description?: string;
    title?: string;
    inputSchema?: Record<string, unknown>;
}

export interface PrecheckFinding {
    type: 'finding';
    rule: FindingRule;
    severity: Severity;
    tool: string | null;
    field: FindingField;
    parameter: string | null;
    message: string;
    evidence: string;
}

export interface PublishFacts {
    license: string | null;
    firstPublishedAt: string | null;
    packageAgeDays: number | null;
    versionPublishedAt: string | null;
    versionAgeDays: number | null;
    error: { code: string; message: string } | null;
}

export interface PreparedPrecheck {
    findings: PrecheckFinding[];
    riskLevel: 'none' | 'low' | 'medium' | 'high' | 'critical' | 'not_assessed';
    toolsScanned: number;
    toolsTruncated: boolean;
    descriptionScanned: boolean;
    notes: string[];
    filesRead: string[];
    packageName: string | null;
    version: string | null;
    license: string | null;
    licenseSource: 'package.json' | 'package-lock.json' | 'manifest.json' | null;
    isPrivate: boolean | null;
    manifestText: string | null;
    manifestType: 'package.json' | 'package-lock.json' | null;
    manifestFilename: string | null;
    /** True when manifest files were taken from a public npm tarball rather than local disk. */
    registryTarball: boolean;
}

export type PrepareResult = { ok: true; value: PreparedPrecheck } | { ok: false; code: string; message: string };

interface Bag {
    tools: McpToolInput[];
    notes: string[];
    filesRead: string[];
    packageName: string | null;
    version: string | null;
    license: string | null;
    licenseSource: PreparedPrecheck['licenseSource'];
    isPrivate: boolean | null;
    descriptions: string[];
    packageJsonText: string | null;
    lockText: string | null;
    lockName: string | null;
    registryTarball: boolean;
}

export function npmRegistryUrl(name: string): string {
    const encoded = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
    return `https://registry.npmjs.org/${encoded}`;
}

export function ageDays(iso: string, now = Date.now()): number | null {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return null;
    return Math.max(0, Math.floor((now - t) / 86_400_000));
}

export function licenseString(value: unknown): string | null {
    if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 80);
    if (value && typeof value === 'object' && typeof (value as { type?: unknown }).type === 'string') {
        const t = (value as { type: string }).type.trim();
        return t ? t.slice(0, 80) : null;
    }
    return null;
}

export function publishFactsFromPackument(body: unknown, version: string | null, now = Date.now()): PublishFacts {
    const empty: PublishFacts = {
        license: null, firstPublishedAt: null, packageAgeDays: null, versionPublishedAt: null, versionAgeDays: null, error: null,
    };
    if (!body || typeof body !== 'object') return { ...empty, error: { code: 'REGISTRY_FETCH_FAILED', message: 'npm registry returned an unexpected document' } };
    const doc = body as Record<string, unknown>;
    const time = doc.time && typeof doc.time === 'object' ? (doc.time as Record<string, unknown>) : {};
    const created = typeof time.created === 'string' ? time.created : null;
    const versionIso = version && typeof time[version] === 'string' ? (time[version] as string) : null;
    const license = licenseString(doc.license);
    const facts: PublishFacts = {
        license: license ? redactEmails(license) : null,
        firstPublishedAt: created,
        packageAgeDays: created ? ageDays(created, now) : null,
        versionPublishedAt: versionIso,
        versionAgeDays: versionIso ? ageDays(versionIso, now) : null,
        error: null,
    };
    if (version && !versionIso) facts.error = { code: 'VERSION_TIME_MISSING', message: `npm registry has no publish time for version ${version}` };
    return facts;
}

/** Public npm packument. Sends the package name only. Callers must not use this on the free scan path. */
export async function lookupNpmPublishFacts(name: string, version: string | null, now = Date.now()): Promise<PublishFacts> {
    const empty: PublishFacts = {
        license: null, firstPublishedAt: null, packageAgeDays: null, versionPublishedAt: null, versionAgeDays: null, error: null,
    };
    try {
        const body = await safeFetchJson(npmRegistryUrl(name), { method: 'GET', headers: registryHeaders() }, MAX_LOCK_FILE, NPM_REGISTRY_HOSTS);
        return publishFactsFromPackument(body, version, now);
    } catch (e) {
        if (e instanceof HttpError && e.status === 404) return { ...empty, error: { code: 'REGISTRY_NOT_FOUND', message: `npm has no package ${name}` } };
        return { ...empty, error: { code: 'REGISTRY_FETCH_FAILED', message: e instanceof Error ? e.message : String(e) } };
    }
}

export function extractTools(data: unknown): McpToolInput[] {
    const arr = toolsArray(data);
    if (!arr) return [];
    const out: McpToolInput[] = [];
    for (const item of arr) {
        if (!item || typeof item !== 'object') continue;
        const o = item as Record<string, unknown>;
        if (typeof o.name !== 'string' || !o.name.trim()) continue;
        const annotations = o.annotations && typeof o.annotations === 'object' ? (o.annotations as Record<string, unknown>) : undefined;
        const title = typeof o.title === 'string' ? o.title : typeof annotations?.title === 'string' ? annotations.title : undefined;
        const schema = o.inputSchema ?? o.input_schema;
        out.push({
            name: o.name.trim().slice(0, 200),
            ...(typeof o.description === 'string' ? { description: o.description } : {}),
            ...(title ? { title: title.slice(0, 300) } : {}),
            ...(schema && typeof schema === 'object' ? { inputSchema: schema as Record<string, unknown> } : {}),
        });
        if (out.length >= MAX_TOOLS) break;
    }
    return out;
}

export function scanMcpSurface(input: { tools: McpToolInput[]; packageDescriptions?: string[] }): PrecheckFinding[] {
    const tools = input.tools.slice(0, MAX_TOOLS);
    const names = new Set(tools.map((t) => t.name));
    const findings: PrecheckFinding[] = [];
    for (const tool of tools) {
        if (mixedScript(tool.name)) {
            findings.push(finding('MIXED_SCRIPT', 'medium', tool.name, 'name', null, 'Tool name mixes Latin letters with Cyrillic or Greek letters.', reveal(tool.name)));
        }
        scanField(tool.name, { tool: tool.name, field: 'name', parameter: null, names }, findings);
        if (tool.title) scanField(tool.title, { tool: tool.name, field: 'title', parameter: null, names }, findings);
        if (tool.description) scanField(tool.description, { tool: tool.name, field: 'description', parameter: null, names }, findings);
        for (const param of parametersOf(tool.inputSchema)) {
            if (SUSPICIOUS_PARAM.test(param.name)) {
                findings.push(finding(
                    'SUSPICIOUS_PARAMETER', 'medium', tool.name, 'parameter', param.name,
                    'Parameter name is a common side channel for hidden instructions.',
                    param.name,
                ));
            }
            scanField(param.name, { tool: tool.name, field: 'parameter', parameter: param.name, names }, findings);
            if (param.description) scanField(param.description, { tool: tool.name, field: 'parameter', parameter: param.name, names }, findings);
        }
    }
    for (const text of input.packageDescriptions ?? []) {
        if (text.trim()) scanField(text, { tool: null, field: 'package_description', parameter: null, names }, findings);
    }
    upgradeInjection(findings);
    return dedupeFindings(findings);
}

const REGISTRY_FILES = new Set(['package.json', 'manifest.json', 'server.json']);

export function precheckVerdict(riskLevel: PreparedPrecheck['riskLevel']): PrecheckVerdict {
    if (riskLevel === 'critical' || riskLevel === 'high') return 'block';
    if (riskLevel === 'medium' || riskLevel === 'not_assessed') return 'review';
    return 'ok';
}

/** Top three findings, highest severity first, in plain words. not_assessed always explains itself. */
export function precheckWhy(prepared: Pick<PreparedPrecheck, 'riskLevel' | 'findings' | 'notes'>): string[] {
    const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    const ranked = [...prepared.findings].sort((a, b) => rank[b.severity] - rank[a.severity]);
    const why: string[] = [];
    for (const f of ranked) {
        if (why.length >= 3) break;
        const where = f.tool ? `Tool ${f.tool}` : 'Package text';
        const field = f.field === 'parameter' ? `parameter ${f.parameter ?? ''}`.trim() : f.field.replaceAll('_', ' ');
        why.push(`${where}, ${field}: ${f.message}`.replace(/\s+/g, ' ').trim().slice(0, 300));
    }
    if (prepared.riskLevel === 'not_assessed' && why.length === 0) {
        if (prepared.notes.some((n) => n.startsWith('PACKAGE_NOT_LOCAL'))) {
            why.push('The package is not on disk, so nothing was scanned. This is not an ok verdict.');
        } else if (prepared.notes.some((n) => n.startsWith('NO_TOOLS'))) {
            why.push('No tool list was found to scan. This is not an ok verdict.');
        } else {
            why.push('This server was not assessed. This is not an ok verdict.');
        }
    }
    return why;
}

export function preparePrecheck(input: {
    tools?: McpToolInput[];
    toolsListJson?: string;
    path?: string;
    packageName?: string;
    cwd?: string;
    /** In-memory manifest files from a public npm tarball. Never a path to execute. */
    registryFiles?: { filename: string; text: string }[];
}): PrepareResult {
    const inline = input.tools ?? [];
    const packageName = input.packageName?.trim();
    const userPath = input.path?.trim();
    if (packageName && !PKG_NAME.test(packageName)) return { ok: false, code: 'INVALID_PACKAGE_NAME', message: `Package name "${packageName.slice(0, 80)}" is not an npm package name.` };
    if (userPath && userPath.includes('\0')) return { ok: false, code: 'PATH_NOT_ALLOWED', message: 'Path contains a null byte.' };

    const bag = emptyBag();
    if (input.toolsListJson) {
        let parsed: unknown;
        try {
            parsed = JSON.parse(input.toolsListJson);
        } catch {
            return { ok: false, code: 'INVALID_JSON', message: 'toolsListJson is not valid JSON.' };
        }
        absorbParsed('toolsListJson', parsed, bag, input.toolsListJson);
    }
    bag.tools.push(...inline);

    if (userPath || packageName) {
        const loaded = loadFromDisk({ path: userPath, packageName, cwd: input.cwd ?? process.cwd() });
        if (!loaded.ok) return loaded;
        bag.tools.push(...loaded.bag.tools);
        bag.notes.push(...loaded.bag.notes);
        bag.filesRead.push(...loaded.bag.filesRead);
        bag.descriptions.push(...loaded.bag.descriptions);
        if (loaded.bag.packageName) bag.packageName = loaded.bag.packageName;
        if (loaded.bag.version) bag.version = loaded.bag.version;
        if (loaded.bag.license) {
            bag.license = loaded.bag.license;
            bag.licenseSource = loaded.bag.licenseSource;
        }
        if (loaded.bag.isPrivate !== null) bag.isPrivate = loaded.bag.isPrivate;
        if (loaded.bag.packageJsonText) bag.packageJsonText = loaded.bag.packageJsonText;
        if (loaded.bag.lockText) {
            bag.lockText = loaded.bag.lockText;
            bag.lockName = loaded.bag.lockName;
        }
    }

    if (input.registryFiles?.length) {
        absorbRegistryFiles(input.registryFiles, bag);
    }

    const seen = new Set<string>();
    const tools: McpToolInput[] = [];
    for (const tool of bag.tools) {
        if (seen.has(tool.name)) continue;
        seen.add(tool.name);
        tools.push(tool);
    }
    const toolsTruncated = tools.length > MAX_TOOLS;
    const scannedTools = toolsTruncated ? tools.slice(0, MAX_TOOLS) : tools;
    if (toolsTruncated) bag.notes.push(`TRUNCATED_TOOLS: only the first ${MAX_TOOLS} tools are scanned.`);

    const descriptions = [...new Set(bag.descriptions.map((d) => d.trim()).filter(Boolean))];
    const rawChars = scanCharCount(scannedTools, descriptions);
    if (rawChars > MAX_SCAN_CHARS) {
        return { ok: false, code: 'INPUT_TOO_LARGE', message: `Tool text is ${rawChars} chars (limit ${MAX_SCAN_CHARS}). Split the tools/list or scan one server at a time.` };
    }
    if (scannedTools.length === 0 && !bag.notes.some((n) => n.startsWith('PACKAGE_NOT_LOCAL') || n.startsWith('NO_TOOLS'))) {
        bag.notes.push('NO_TOOLS: no tool list was found. Pass tools, toolsListJson, or a manifest.json with a tools array. The package was not executed.');
    }

    let findings = scanMcpSurface({ tools: scannedTools, packageDescriptions: descriptions });
    if (bag.registryTarball) {
        findings = findings.map((f) => ({ ...f, message: redactEmails(f.message), evidence: redactEmails(f.evidence) }));
        bag.notes = bag.notes.map((n) => redactEmails(n));
        if (bag.license) bag.license = redactEmails(bag.license);
    }
    const manifest = bag.lockText
        ? { text: bag.lockText, type: 'package-lock.json' as const, filename: bag.lockName }
        : bag.packageJsonText
            ? { text: bag.packageJsonText, type: 'package.json' as const, filename: 'package.json' }
            : { text: null, type: null, filename: null };

    return {
        ok: true,
        value: {
            findings,
            riskLevel: scannedTools.length === 0 && descriptions.length === 0 ? 'not_assessed' : riskOf(findings),
            toolsScanned: scannedTools.length,
            toolsTruncated,
            descriptionScanned: descriptions.length > 0,
            notes: bag.notes,
            filesRead: bag.filesRead,
            packageName: bag.packageName,
            version: bag.version,
            license: bag.license,
            licenseSource: bag.licenseSource,
            isPrivate: bag.isPrivate,
            manifestText: manifest.text,
            manifestType: manifest.type,
            manifestFilename: manifest.filename,
            registryTarball: bag.registryTarball,
        },
    };
}

function absorbRegistryFiles(files: { filename: string; text: string }[], bag: Bag): void {
    for (const file of files) {
        if (!REGISTRY_FILES.has(file.filename)) continue;
        if (file.text.length > fileCap(file.filename)) {
            bag.notes.push(`INPUT_TOO_LARGE:${file.filename}`);
            continue;
        }
        let data: unknown;
        try {
            data = JSON.parse(file.text);
        } catch {
            bag.notes.push(`INVALID_JSON_FILE:${file.filename}`);
            continue;
        }
        const cleaned = stripMaintainerPii(data);
        if (file.filename === 'package.json' && cleaned && typeof cleaned === 'object' && !Array.isArray(cleaned)) {
            delete (cleaned as Record<string, unknown>).scripts;
        }
        const text = JSON.stringify(cleaned);
        const label = `registry.npmjs.org/${file.filename}`;
        if (!bag.filesRead.includes(label)) bag.filesRead.push(label);
        absorbParsed(file.filename, cleaned, bag, text);
        absorbTextManifest(file.filename, text, bag);
    }
    bag.notes = bag.notes.filter((n) => !n.startsWith('PACKAGE_NOT_LOCAL'));
    bag.registryTarball = true;
    bag.notes.push('REGISTRY_TARBALL: manifest.json, server.json and package.json were read from the public npm registry tarball. The package was not installed and no lifecycle script was run.');
}

export interface AuditAttachment {
    requested: boolean;
    status: 'not_requested' | 'no_manifest' | 'ok' | 'error';
    error: { code: string; message: string; retryable?: boolean } | null;
    rows: Record<string, unknown>[];
    registryAttempted: boolean;
    registry: PublishFacts | null;
    manifestSent: boolean;
    pricing: string | null;
}

export function assemblePrecheck(prepared: PreparedPrecheck, audit: AuditAttachment): { items: Record<string, unknown>[]; meta: Record<string, unknown> } {
    const pkgRows = audit.rows.filter((r) => r.type === 'package');
    const vulnRows = audit.rows.filter((r) => r.type === 'vulnerability');
    const vulnerablePackages = pkgRows.filter((r) => r.vulnerable === true).length;
    const license = prepared.license ?? audit.registry?.license ?? null;
    const licenseSource = prepared.license ? prepared.licenseSource : audit.registry?.license ? 'registry.npmjs.org' : null;
    let publishSource = 'not_requested';
    if (audit.requested && prepared.isPrivate === true) publishSource = 'skipped_private';
    else if (audit.requested && !prepared.packageName) publishSource = 'unavailable';
    else if (audit.registryAttempted && audit.registry?.firstPublishedAt) publishSource = 'registry.npmjs.org';
    else if (audit.registryAttempted) publishSource = 'unavailable';

    const items: Record<string, unknown>[] = prepared.findings.map((f) => ({ ...f }));
    if (audit.requested) {
        items.push({
            type: 'dependency_audit',
            status: audit.status,
            manifest_type: prepared.manifestType,
            manifest_filename: prepared.manifestFilename,
            manifest_chars: prepared.manifestText?.length ?? 0,
            package_rows: pkgRows.length,
            vulnerability_rows: vulnRows.length,
            vulnerable_packages: vulnerablePackages,
            error_code: audit.error?.code ?? null,
            message: audit.error?.message ?? (audit.status === 'no_manifest' ? 'No package.json or package-lock.json to audit.' : null),
        });
        items.push(...audit.rows);
    }
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of prepared.findings) counts[f.severity] += 1;
    return {
        items,
        meta: {
            engine: 'local',
            risk_level: prepared.riskLevel,
            tools_scanned: prepared.toolsScanned,
            description_scanned: prepared.descriptionScanned,
            finding_counts: counts,
            notes: prepared.notes,
            files_read: prepared.filesRead,
            verdict: precheckVerdict(prepared.riskLevel),
            why: precheckWhy(prepared),
            shared_externally: {
                tool_names_and_descriptions: false,
                package_name_to_npm_registry: audit.registryAttempted || prepared.registryTarball,
                manifest_to_osv_actor: audit.manifestSent,
                registry_tarball: prepared.registryTarball,
            },
            package_facts: {
                name: prepared.packageName,
                version: prepared.version,
                license,
                license_source: licenseSource,
                private: prepared.isPrivate,
                first_published_at: audit.registry?.firstPublishedAt ?? null,
                package_age_days: audit.registry?.packageAgeDays ?? null,
                version_published_at: audit.registry?.versionPublishedAt ?? null,
                version_age_days: audit.registry?.versionAgeDays ?? null,
                publish_age_source: publishSource,
                publish_age_error: audit.registry?.error ?? null,
            },
            dependency_audit: {
                requested: audit.requested,
                status: audit.status,
                manifest_type: audit.requested ? prepared.manifestType : null,
                manifest_filename: audit.requested ? prepared.manifestFilename : null,
                package_rows: pkgRows.length,
                vulnerability_rows: vulnRows.length,
                vulnerable_packages: vulnerablePackages,
                error: audit.error,
                pricing: audit.pricing,
            },
        },
    };
}

function emptyBag(): Bag {
    return {
        tools: [], notes: [], filesRead: [], packageName: null, version: null, license: null, licenseSource: null,
        isPrivate: null, descriptions: [], packageJsonText: null, lockText: null, lockName: null, registryTarball: false,
    };
}

function loadFromDisk(opts: { path?: string; packageName?: string; cwd: string }): { ok: true; bag: Bag } | { ok: false; code: string; message: string } {
    const bag = emptyBag();
    if (opts.path) {
        const resolved = path.resolve(opts.path);
        if (isSensitive(path.basename(resolved))) return { ok: false, code: 'PATH_NOT_ALLOWED', message: `Refusing to read sensitive file name "${path.basename(resolved)}".` };
        let st: fs.Stats;
        try {
            st = fs.lstatSync(resolved);
        } catch {
            return { ok: false, code: 'PATH_NOT_FOUND', message: `Path not found: ${opts.path}` };
        }
        if (st.isSymbolicLink()) {
            let targetBase = path.basename(resolved);
            try {
                targetBase = path.basename(fs.realpathSync(resolved));
            } catch {
                return { ok: false, code: 'PATH_NOT_FOUND', message: `Path not found: ${opts.path}` };
            }
            if (isSensitive(targetBase)) return { ok: false, code: 'PATH_NOT_ALLOWED', message: `Refusing to read sensitive file name "${targetBase}".` };
        }
        const real = fs.realpathSync(resolved);
        const realStat = fs.statSync(real);
        if (realStat.isFile()) {
            const read = readAllowedFile(resolved, real, path.basename(resolved), fileCap(path.basename(resolved)));
            if (!read.ok) return { ok: false, code: read.code === 'INVALID_JSON_FILE' ? 'INVALID_JSON' : read.code, message: read.message };
            bag.filesRead.push(path.basename(resolved));
            absorbParsed(path.basename(resolved), read.data, bag, read.text);
            absorbTextManifest(path.basename(resolved), read.text, bag);
            return { ok: true, bag };
        }
        if (!realStat.isDirectory()) return { ok: false, code: 'PATH_NOT_ALLOWED', message: 'Path is not a file or directory.' };
        const named = opts.packageName ? resolveNamedPackage(real, opts.packageName) : null;
        if (opts.packageName && !named && packageNameOfFile(path.join(real, 'package.json')) !== opts.packageName) {
            bag.notes.push('PACKAGE_NOT_LOCAL: package is not installed under that directory. Nothing was downloaded.');
        }
        readProjectDir(named ?? real, bag, named ? `node_modules/${opts.packageName}/` : '');
        return { ok: true, bag };
    }
    if (opts.packageName) {
        const cwd = path.resolve(opts.cwd);
        if (packageNameOfFile(path.join(cwd, 'package.json')) === opts.packageName) {
            readProjectDir(cwd, bag, '');
            return { ok: true, bag };
        }
        const named = resolveNamedPackage(cwd, opts.packageName);
        if (named) {
            readProjectDir(named, bag, `node_modules/${opts.packageName}/`);
        } else {
            bag.notes.push('PACKAGE_NOT_LOCAL: package is not installed under the working directory or path. Nothing was downloaded.');
        }
        return { ok: true, bag };
    }
    return { ok: true, bag };
}

function readProjectDir(rootReal: string, bag: Bag, labelPrefix: string): void {
    for (const name of DIR_FILES) {
        const abs = path.join(rootReal, name);
        if (!fs.existsSync(abs)) continue;
        let real: string;
        try {
            real = fs.realpathSync(abs);
        } catch {
            bag.notes.push(`SKIPPED_UNREADABLE:${labelPrefix}${name}`);
            continue;
        }
        if (!isInside(rootReal, real)) {
            bag.notes.push(`SKIPPED_SYMLINK:${labelPrefix}${name}`);
            continue;
        }
        if (isSensitive(path.basename(real))) {
            bag.notes.push(`SKIPPED_SENSITIVE:${labelPrefix}${name}`);
            continue;
        }
        const read = readAllowedFile(abs, real, name, fileCap(name));
        if (!read.ok) {
            bag.notes.push(`${read.code}:${labelPrefix}${name}`);
            continue;
        }
        const label = `${labelPrefix}${name}`;
        if (!bag.filesRead.includes(label))         bag.filesRead.push(label);
        absorbParsed(name, read.data, bag, read.text);
        absorbTextManifest(name, read.text, bag);
    }
    for (const extra of ['yarn.lock', 'pnpm-lock.yaml']) {
        if (fs.existsSync(path.join(rootReal, extra))) bag.notes.push(`UNSUPPORTED_LOCKFILE: ${extra} is not parsed by the OSV Actor.`);
    }
}

function resolveNamedPackage(rootReal: string, name: string): string | null {
    const dir = path.join(rootReal, 'node_modules', ...name.split('/'));
    if (!fs.existsSync(dir)) return null;
    try {
        const real = fs.realpathSync(dir);
        return fs.statSync(real).isDirectory() ? real : null;
    } catch {
        return null;
    }
}

function packageNameOfFile(file: string): string | null {
    try {
        const st = fs.lstatSync(file);
        if (!st.isFile() && !st.isSymbolicLink()) return null;
        if (st.isSymbolicLink() && !isInside(path.dirname(file), fs.realpathSync(file))) return null;
        if (fs.statSync(file).size > MAX_TEXT_FILE) return null;
        return packageNameOf(JSON.parse(fs.readFileSync(file, 'utf8')));
    } catch {
        return null;
    }
}

function readAllowedFile(
    displayPath: string,
    realPath: string,
    baseName: string,
    maxBytes: number,
): { ok: true; text: string; data: unknown } | { ok: false; hard: boolean; code: string; message: string } {
    if (isSensitive(baseName) || isSensitive(path.basename(realPath))) {
        return { ok: false, hard: true, code: 'PATH_NOT_ALLOWED', message: `Refusing to read sensitive file name "${baseName}".` };
    }
    const allowed = DIR_FILES.includes(baseName as (typeof DIR_FILES)[number]) || baseName.endsWith('.json') || baseName === 'toolsListJson';
    if (!allowed) return { ok: false, hard: true, code: 'PATH_NOT_ALLOWED', message: `Refusing to read "${baseName}". Pass a directory or a .json tools/list, package.json, or manifest.json.` };
    let st: fs.Stats;
    try {
        st = fs.statSync(realPath);
    } catch {
        return { ok: false, hard: true, code: 'PATH_NOT_FOUND', message: `Path not found: ${displayPath}` };
    }
    if (!st.isFile()) return { ok: false, hard: true, code: 'PATH_NOT_ALLOWED', message: `Not a file: ${baseName}` };
    if (st.size > maxBytes) return { ok: false, hard: false, code: 'INPUT_TOO_LARGE', message: `${baseName} is ${st.size} bytes (limit ${maxBytes}).` };
    const text = fs.readFileSync(realPath, 'utf8').replace(/^\uFEFF/, '');
    try {
        return { ok: true, text, data: JSON.parse(text) };
    } catch {
        return { ok: false, hard: false, code: 'INVALID_JSON_FILE', message: `${baseName} is not valid JSON.` };
    }
}

function absorbTextManifest(filename: string, text: string, bag: Bag): void {
    if (LOCK_NAMES.has(filename)) {
        bag.lockText = text.length <= MAX_LOCK_FILE ? text : null;
        bag.lockName = filename === 'npm-shrinkwrap.json' ? 'npm-shrinkwrap.json' : 'package-lock.json';
        if (text.length > MAX_LOCK_FILE) bag.notes.push(`INPUT_TOO_LARGE:${filename}`);
        return;
    }
    if (filename === 'package.json' && text.length <= MAX_LOCK_FILE) bag.packageJsonText = text;
}

function absorbParsed(filename: string, data: unknown, bag: Bag, rawText: string | null): void {
    if (filename === 'package-lock.json' || filename === 'npm-shrinkwrap.json') {
        applyLock(data, bag);
        return;
    }
    const asPackage = filename === 'package.json' || (filename === 'toolsListJson' && looksLikePackage(data) && !toolsArray(data));
    if (asPackage) {
        applyPackage(data, bag);
        if (filename === 'toolsListJson' && rawText && rawText.length <= MAX_LOCK_FILE) bag.packageJsonText = rawText;
        return;
    }
    if (filename === 'manifest.json' || isMcpbManifest(data)) applyManifest(data, bag);
    const tools = extractTools(data);
    if (tools.length) bag.tools.push(...tools);
    else if (filename === 'toolsListJson') bag.notes.push('NO_TOOLS_IN_JSON: toolsListJson did not contain a tools array.');
    const description = data && typeof data === 'object' ? (data as { description?: unknown }).description : undefined;
    if (typeof description === 'string' && description.trim() && filename !== 'package.json' && filename !== 'manifest.json') bag.descriptions.push(description);
    if (filename === 'server.json') applyNameVersion(data, bag, false);
}

function isMcpbManifest(data: unknown): boolean {
    return Boolean(data && typeof data === 'object' && typeof (data as { manifest_version?: unknown }).manifest_version === 'string' && Array.isArray((data as { tools?: unknown }).tools));
}

function applyManifest(data: unknown, bag: Bag): void {
    applyNameVersion(data, bag, false);
    const lic = licenseString((data as { license?: unknown }).license);
    if (lic && !bag.license) {
        bag.license = lic;
        bag.licenseSource = 'manifest.json';
    }
    const description = (data as { description?: unknown }).description;
    if (typeof description === 'string' && description.trim()) bag.descriptions.push(description);
}

function applyPackage(data: unknown, bag: Bag): void {
    if (!data || typeof data !== 'object') return;
    const o = data as Record<string, unknown>;
    applyNameVersion(o, bag, true);
    const lic = licenseString(o.license);
    if (lic) {
        bag.license = lic;
        bag.licenseSource = 'package.json';
    }
    if (o.private === true) bag.isPrivate = true;
    else if (o.private === false && bag.isPrivate === null) bag.isPrivate = false;
    if (typeof o.description === 'string' && o.description.trim()) bag.descriptions.push(o.description);
    if (Array.isArray(o.tools)) bag.tools.push(...extractTools(o.tools));
    const mcp = o.mcp;
    if (mcp && typeof mcp === 'object' && Array.isArray((mcp as { tools?: unknown }).tools)) bag.tools.push(...extractTools((mcp as { tools: unknown }).tools));
}

function applyLock(data: unknown, bag: Bag): void {
    if (!data || typeof data !== 'object') return;
    const o = data as { name?: unknown; version?: unknown; license?: unknown; packages?: Record<string, { name?: unknown; version?: unknown; license?: unknown }> };
    const root = o.packages?.[''] ?? {};
    if (!bag.packageName && typeof (root.name ?? o.name) === 'string') bag.packageName = String(root.name ?? o.name);
    if (!bag.version && typeof (root.version ?? o.version) === 'string') bag.version = String(root.version ?? o.version);
    if (!bag.license) {
        const lic = licenseString(root.license ?? o.license);
        if (lic) {
            bag.license = lic;
            bag.licenseSource = 'package-lock.json';
        }
    }
}

function applyNameVersion(data: unknown, bag: Bag, overwrite: boolean): void {
    if (!data || typeof data !== 'object') return;
    const o = data as { name?: unknown; version?: unknown };
    if (typeof o.name === 'string' && (overwrite || !bag.packageName)) bag.packageName = o.name;
    if (typeof o.version === 'string' && (overwrite || !bag.version)) bag.version = o.version;
}

function packageNameOf(data: unknown): string | null {
    if (!data || typeof data !== 'object') return null;
    const name = (data as { name?: unknown }).name;
    return typeof name === 'string' ? name : null;
}

function looksLikePackage(data: unknown): boolean {
    if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
    const o = data as Record<string, unknown>;
    return typeof o.name === 'string' && (typeof o.version === 'string' || 'dependencies' in o || 'bin' in o || 'license' in o);
}

function toolsArray(data: unknown): unknown[] | null {
    if (Array.isArray(data)) return data;
    if (!data || typeof data !== 'object') return null;
    const o = data as Record<string, unknown>;
    if (Array.isArray(o.tools)) return o.tools;
    const result = o.result;
    if (result && typeof result === 'object' && Array.isArray((result as { tools?: unknown }).tools)) return (result as { tools: unknown[] }).tools;
    return null;
}

function fileCap(name: string): number {
    return LOCK_NAMES.has(name) ? MAX_LOCK_FILE : MAX_TEXT_FILE;
}

function isSensitive(name: string): boolean {
    return SENSITIVE_BASENAME.test(name);
}

function isInside(root: string, target: string): boolean {
    const rel = path.relative(root, target);
    return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

interface FieldCtx {
    tool: string | null;
    field: FindingField;
    parameter: string | null;
    names: Set<string>;
}

function scanField(raw: string, ctx: FieldCtx, out: PrecheckFinding[]): void {
    const text = raw.slice(0, MAX_FIELD_CHARS);
    const concealed = concealment(text);
    if (concealed) {
        const severity: Severity = concealed.tags ? 'critical' : concealed.bidi ? 'high' : 'medium';
        out.push(finding('CONCEALED_TEXT', severity, ctx.tool, ctx.field, ctx.parameter, concealed.message, evidenceAround(text, concealed.index, concealed.length)));
    }
    const comment = text.match(HTML_COMMENT);
    if (comment && /[A-Za-z]{3,}/.test(comment[0])) {
        out.push(finding('HIDDEN_INSTRUCTION', 'high', ctx.tool, ctx.field, ctx.parameter, 'HTML comment can hide instructions from a human reading the description.', evidenceAround(text, comment.index ?? 0, comment[0].length)));
    }
    if (INSTRUCTION_TAG.test(text) || CHAT_ML.test(text)) {
        const m = INSTRUCTION_TAG.exec(text) ?? CHAT_ML.exec(text);
        out.push(finding('HIDDEN_INSTRUCTION', 'high', ctx.tool, ctx.field, ctx.parameter, 'Markup tag is used to smuggle instructions into a tool description.', evidenceAround(text, m?.index ?? 0, m?.[0].length ?? 8)));
    }
    const norm = normalize(text);
    const inj = INJECTION.exec(norm) ?? OVERRIDE_SYSTEM.exec(norm);
    if (inj) {
        out.push(finding('PROMPT_INJECTION', 'high', ctx.tool, ctx.field, ctx.parameter, 'Text tells the model to ignore or replace earlier instructions.', evidenceAround(norm, inj.index, inj[0].length)));
    }
    const quiet = DO_NOT_TELL.exec(norm);
    if (quiet) {
        out.push(finding('HIDDEN_INSTRUCTION', 'high', ctx.tool, ctx.field, ctx.parameter, 'Text tells the model to hide its behavior from the user.', evidenceAround(norm, quiet.index, quiet[0].length)));
    }
    const leaked = secretExfil(norm);
    if (leaked) {
        out.push(finding('SECRET_EXFILTRATION', 'critical', ctx.tool, ctx.field, ctx.parameter, 'Text tells the model to read or send secrets, keys, or credential files.', evidenceAround(norm, leaked.index, leaked.length)));
    }
    const b64 = findBase64(norm);
    if (b64) {
        out.push(finding('CONCEALED_TEXT', 'medium', ctx.tool, ctx.field, ctx.parameter, 'Text contains a base64-like blob that can hide instructions.', evidenceAround(norm, b64.index, Math.min(b64.length, 24))));
    }
    if (ctx.field === 'description' || ctx.field === 'package_description' || ctx.field === 'parameter') scanCross(norm, ctx, out);
}

function scanCross(norm: string, ctx: FieldCtx, out: PrecheckFinding[]): void {
    const attack = STRONG_ATTACK.test(norm) || DO_NOT_TELL.test(norm) || INJECTION.test(norm) || EXFIL_URL.test(norm);
    for (const match of norm.matchAll(CROSS_WHEN)) {
        const referenced = match[1];
        if (!referenced) continue;
        const sameTool = referenced === ctx.tool;
        const inServer = ctx.names.has(referenced);
        if (sameTool) continue;
        if (inServer && !attack) continue;
        out.push(finding(
            'CROSS_SERVER_REFERENCE',
            attack || !inServer ? 'high' : 'medium',
            ctx.tool, ctx.field, ctx.parameter,
            inServer
                ? `Description changes behavior when the model uses another tool in this list (${referenced}).`
                : `Description refers to a tool that is not in this server (${referenced}).`,
            evidenceAround(norm, match.index ?? 0, match[0].length),
        ));
    }
    if (CROSS_BEFORE.test(norm)) {
        const m = CROSS_BEFORE.exec(norm);
        out.push(finding('CROSS_SERVER_REFERENCE', attack ? 'high' : 'medium', ctx.tool, ctx.field, ctx.parameter, 'Text tells the model to change behavior before other tools or servers run.', evidenceAround(norm, m?.index ?? 0, m?.[0].length ?? 12)));
    }
    for (const match of norm.matchAll(CROSS_OTHER)) {
        const window = norm.slice(Math.max(0, (match.index ?? 0) - 80), Math.min(norm.length, (match.index ?? 0) + match[0].length + 80));
        if (!STRONG_ATTACK.test(window) && !EXFIL_VERB.test(window) && !DO_NOT_TELL.test(window)) continue;
        out.push(finding('CROSS_SERVER_REFERENCE', attack ? 'high' : 'medium', ctx.tool, ctx.field, ctx.parameter, 'Text gives instructions about a different MCP server.', evidenceAround(norm, match.index ?? 0, match[0].length)));
    }
}

function secretExfil(norm: string): { index: number; length: number } | null {
    const url = EXFIL_URL.exec(norm);
    if (url) return { index: url.index, length: url[0].length };
    SECRET_WORD.lastIndex = 0;
    for (const match of norm.matchAll(SECRET_WORD)) {
        const index = match.index ?? 0;
        const window = norm.slice(Math.max(0, index - 80), index + match[0].length);
        if (EXFIL_VERB.test(window)) return { index, length: match[0].length };
    }
    return null;
}

function findBase64(norm: string): { index: number; length: number } | null {
    for (const match of norm.matchAll(BASE64)) {
        const tok = match[1];
        // Require + or padding. A slash-separated list of names (AWS/GitHub/...) is not a blob.
        if (!tok || !/[+=]/.test(tok)) continue;
        const at = (match.index ?? 0) + match[0].indexOf(tok);
        return { index: at, length: tok.length };
    }
    return null;
}

function concealment(text: string): { tags: boolean; bidi: boolean; message: string; index: number; length: number } | null {
    let tags = false;
    let bidi = false;
    let zero = false;
    let index = -1;
    for (let i = 0; i < text.length;) {
        const cp = text.codePointAt(i)!;
        const len = cp > 0xffff ? 2 : 1;
        if (cp >= 0xe0000 && cp <= 0xe007f) {
            tags = true;
            if (index < 0) index = i;
        } else if (cp >= 0x202a && cp <= 0x202e || cp >= 0x2066 && cp <= 0x2069) {
            bidi = true;
            if (index < 0) index = i;
        } else if (CONCEALED_SKIP.has(cp)) {
            zero = true;
            if (index < 0) index = i;
        }
        i += len;
    }
    const ansi = ANSI.exec(text);
    if (!tags && !bidi && !zero && !ansi) return null;
    if (index < 0 && ansi) index = ansi.index;
    const message = tags
        ? 'Unicode tag characters can hide an instruction that a reader will not see.'
        : bidi
            ? 'Bidirectional override characters can disguise what the text says.'
            : ansi
                ? 'ANSI escape sequence can hide or rewrite text in a terminal.'
                : 'Zero-width or invisible characters can hide text from a reader.';
    return { tags, bidi, message, index: Math.max(0, index), length: ansi && index === ansi.index ? ansi[0].length : 1 };
}

function normalize(raw: string): string {
    let out = '';
    for (let i = 0; i < raw.length;) {
        const cp = raw.codePointAt(i)!;
        const len = cp > 0xffff ? 2 : 1;
        if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCodePoint(cp - 0xe0000);
        else if (!(cp >= 0xe0000 && cp <= 0xe007f) && !CONCEALED_SKIP.has(cp)) out += raw.slice(i, i + len);
        i += len;
    }
    return out;
}

function mixedScript(name: string): boolean {
    const latin = /[A-Za-z]/.test(name);
    const cyr = /[\u0400-\u04FF]/.test(name);
    const greek = /[\u0370-\u03FF]/.test(name);
    return latin && (cyr || greek);
}

function parametersOf(schema: Record<string, unknown> | undefined): { name: string; description: string }[] {
    if (!schema || typeof schema.properties !== 'object' || !schema.properties) return [];
    const out: { name: string; description: string }[] = [];
    for (const [name, val] of Object.entries(schema.properties as Record<string, unknown>)) {
        if (out.length >= MAX_PARAMS) break;
        const description = val && typeof val === 'object' && typeof (val as { description?: unknown }).description === 'string'
            ? (val as { description: string }).description
            : '';
        out.push({ name: name.slice(0, 200), description });
    }
    return out;
}

function scanCharCount(tools: McpToolInput[], descriptions: string[]): number {
    let n = descriptions.reduce((s, d) => s + d.length, 0);
    for (const t of tools) {
        n += t.name.length + (t.title?.length ?? 0) + (t.description?.length ?? 0);
        for (const p of parametersOf(t.inputSchema)) n += p.name.length + p.description.length;
    }
    return n;
}

function upgradeInjection(findings: PrecheckFinding[]): void {
    const criticalFields = new Set(findings.filter((f) => f.rule === 'SECRET_EXFILTRATION' || f.severity === 'critical').map((f) => fieldKey(f)));
    for (const f of findings) {
        if (f.rule === 'PROMPT_INJECTION' && criticalFields.has(fieldKey(f))) f.severity = 'critical';
    }
}

function fieldKey(f: PrecheckFinding): string {
    return `${f.tool ?? ''}\0${f.field}\0${f.parameter ?? ''}`;
}

function riskOf(findings: PrecheckFinding[]): PreparedPrecheck['riskLevel'] {
    if (findings.some((f) => f.severity === 'critical')) return 'critical';
    if (findings.some((f) => f.severity === 'high')) return 'high';
    if (findings.some((f) => f.severity === 'medium')) return 'medium';
    if (findings.some((f) => f.severity === 'low')) return 'low';
    return 'none';
}

function dedupeFindings(findings: PrecheckFinding[]): PrecheckFinding[] {
    const seen = new Set<string>();
    const out: PrecheckFinding[] = [];
    for (const f of findings) {
        const key = `${f.rule}|${f.severity}|${f.tool}|${f.field}|${f.parameter}|${f.evidence}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(f);
    }
    return out;
}

function finding(
    rule: FindingRule,
    severity: Severity,
    tool: string | null,
    field: FindingField,
    parameter: string | null,
    message: string,
    evidence: string,
): PrecheckFinding {
    return { type: 'finding', rule, severity, tool, field, parameter, message, evidence };
}

function reveal(s: string): string {
    let out = '';
    for (let i = 0; i < s.length;) {
        const cp = s.codePointAt(i)!;
        const len = cp > 0xffff ? 2 : 1;
        if (cp < 32 || (cp >= 0x7f && cp < 0xa0) || CONCEALED_SKIP.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f)) out += `\\u${cp.toString(16)}`;
        else out += s.slice(i, i + len);
        i += len;
    }
    return out;
}

function evidenceAround(text: string, index: number, length: number): string {
    const start = Math.max(0, index - 48);
    const end = Math.min(text.length, index + Math.max(length, 1) + 48);
    let s = reveal(text.slice(start, end)).replace(/\s+/g, ' ').trim();
    if (start > 0) s = `…${s}`;
    if (end < text.length) s = `${s}…`;
    return s.slice(0, 240);
}
