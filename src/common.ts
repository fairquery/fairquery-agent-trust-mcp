/**
 * Shared helpers: result shaping, paging, named errors, hardened fetch, Apify Actor proxy.
 * - Free tools never touch Apify or any Fairquery-owned endpoint.
 * - Paid tools use ONLY the user's own APIFY_TOKEN from the environment; it is never logged or echoed.
 */
import { z } from 'zod';

export const VERSION = '1.1.13';
const APIFY_BASE = 'https://api.apify.com/v2';
export const DEFAULT_TIMEOUT_MS = 20_000;
export const ACTOR_TIMEOUT_SECS = 300;

export const LOCAL_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;
export const READ_ONLY_REMOTE = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

export type ToolResult = {
    content: { type: 'text'; text: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
};

export const rowsOutputSchema = {
    count: z.number().int().describe('Number of rows returned'),
    items: z.array(z.record(z.string(), z.unknown())).describe('Result rows; each has a "type" field (data rows or "error" rows with code/message/retryable)'),
};

export const pagedOutputSchema = {
    count: z.number().int().describe('Number of items in this page'),
    total: z.number().int().describe('Total items before paging'),
    offset: z.number().int().describe('Offset of the first item in this page'),
    hasMore: z.boolean().describe('True if more items exist after this page'),
    nextOffset: z.number().int().nullable().describe('Offset to pass for the next page, or null'),
    meta: z.record(z.string(), z.unknown()).optional().describe('Tool-specific context (summary counts, cost notes, ...)'),
    items: z.array(z.record(z.string(), z.unknown())).describe('Result rows for this page'),
};

export function jsonResult(obj: Record<string, unknown>): ToolResult {
    return { content: [{ type: 'text', text: JSON.stringify(obj, null, 2) }], structuredContent: obj };
}

export function rowsResult(items: unknown): ToolResult {
    const rows = Array.isArray(items) ? (items as Record<string, unknown>[]) : [items as Record<string, unknown>];
    return jsonResult({ count: rows.length, items: rows });
}

export function pagedResult<T>(all: T[], offset: number, limit: number, meta?: Record<string, unknown>): ToolResult {
    const items = all.slice(offset, offset + limit) as Record<string, unknown>[];
    const hasMore = offset + items.length < all.length;
    return jsonResult({
        count: items.length,
        total: all.length,
        offset,
        hasMore,
        nextOffset: hasMore ? offset + items.length : null,
        ...(meta ? { meta } : {}),
        items,
    });
}

export function errorResult(code: string, message: string, retryable = false): ToolResult {
    return { content: [{ type: 'text', text: JSON.stringify({ error: code, message, retryable }, null, 2) }], isError: true };
}

export function compact(args: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args)) if (v !== undefined) out[k] = v;
    return out;
}

export const limitArg = (def: number, max: number) =>
    z.number().int().min(1).max(max).default(def).describe(`Optional page size: items to return, integer 1-${max} (default ${def}). Example: ${Math.min(def, 50)}`);
export const offsetArg = z
    .number()
    .int()
    .min(0)
    .max(1_000_000)
    .default(0)
    .describe('Optional zero-based number of items to skip, integer 0-1000000 (default 0); pass nextOffset from the previous response, e.g. 100');

/** Fixed hosts the free tools may contact. No user-controlled URL is ever fetched by a free tool. */
const FREE_HOST_ALLOWLIST = new Set(['api.osv.dev']);

/** Public npm registry only (packuments and tarballs). Never www.npmjs.com. */
export const NPM_REGISTRY_HOSTS = new Set(['registry.npmjs.org']);
/** Public PyPI JSON API only. Never the HTML site and never /simple/. */
export const PYPI_HOSTS = new Set(['pypi.org']);

/** Identifying User-Agent for npm registry and PyPI JSON reads. Contact is info@getfairquery.com. */
export const REGISTRY_USER_AGENT = 'Fairquery (info@getfairquery.com)';

export function registryHeaders(extra?: Record<string, string>): Record<string, string> {
    return { Accept: 'application/json', 'User-Agent': REGISTRY_USER_AGENT, ...extra };
}

export class HttpError extends Error {
    constructor(
        public status: number,
        message: string,
    ) {
        super(message);
    }
}

/**
 * Hardened fetch for free tools: https only, host allow-list, no redirects followed,
 * timeout, response size cap. (SSRF-safe by construction: the host is never user-supplied.)
 */
export async function safeFetchJson(
    url: string,
    init: RequestInit = {},
    maxBytes = 5_000_000,
    hosts: ReadonlySet<string> = FREE_HOST_ALLOWLIST,
    fetchImpl: typeof fetch = fetch,
): Promise<unknown> {
    const u = new URL(url);
    if (u.protocol !== 'https:' || !hosts.has(u.hostname)) throw new Error(`HOST_NOT_ALLOWED: ${u.hostname}`);
    const res = await fetchImpl(u, { ...init, redirect: 'error', signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS) });
    const buf = await readCapped(res, maxBytes);
    if (!res.ok) throw new HttpError(res.status, `${init.method ?? 'GET'} ${u.origin}${u.pathname} -> HTTP ${res.status}`);
    return JSON.parse(buf);
}

/** Same host rules as safeFetchJson, returning bytes. Used for npm pack tarballs. */
export async function safeFetchBytes(
    url: string,
    init: RequestInit = {},
    maxBytes = 8_000_000,
    hosts: ReadonlySet<string> = NPM_REGISTRY_HOSTS,
    fetchImpl: typeof fetch = fetch,
): Promise<Buffer> {
    const u = new URL(url);
    if (u.protocol !== 'https:' || u.username || u.password || (u.port !== '' && u.port !== '443') || !hosts.has(u.hostname)) {
        throw new Error(`HOST_NOT_ALLOWED: ${u.hostname}`);
    }
    const res = await fetchImpl(u, { ...init, redirect: 'error', signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS) });
    const len = Number(res.headers.get('content-length') ?? 0);
    if (len > maxBytes) {
        await res.body?.cancel().catch(() => undefined);
        throw new Error(`RESPONSE_TOO_LARGE: ${len} bytes`);
    }
    const reader = res.body?.getReader();
    if (!reader) {
        if (!res.ok) throw new HttpError(res.status, `${init.method ?? 'GET'} ${u.origin}${u.pathname} -> HTTP ${res.status}`);
        return Buffer.alloc(0);
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
            await reader.cancel();
            throw new Error(`RESPONSE_TOO_LARGE: > ${maxBytes} bytes`);
        }
        chunks.push(value);
    }
    if (!res.ok) throw new HttpError(res.status, `${init.method ?? 'GET'} ${u.origin}${u.pathname} -> HTTP ${res.status}`);
    return Buffer.concat(chunks);
}

/**
 * One public-registry JSON GET. Sends the identifying User-Agent. On 429 or 503, waits once and retries once.
 * Callers run these one after another (no parallel registry fan-out).
 */
export async function registryGetJson(url: string, hosts: ReadonlySet<string>, fetchImpl: typeof fetch = fetch): Promise<unknown> {
    assertPublicRegistryUrl(url, hosts);
    const init = { method: 'GET', headers: registryHeaders() };
    try {
        return await safeFetchJson(url, init, 8_000_000, hosts, fetchImpl);
    } catch (e) {
        if (e instanceof HttpError && (e.status === 429 || e.status === 503)) {
            await new Promise((r) => setTimeout(r, 2_000));
            return await safeFetchJson(url, init, 8_000_000, hosts, fetchImpl);
        }
        throw e;
    }
}

/** npm tarball bytes. Same User-Agent and one retry on 429 or 503. Host stays registry.npmjs.org. */
export async function registryGetBytes(url: string, maxBytes: number, fetchImpl: typeof fetch = fetch): Promise<Buffer> {
    assertPublicRegistryUrl(url, NPM_REGISTRY_HOSTS);
    const init = { method: 'GET', headers: { ...registryHeaders(), Accept: 'application/octet-stream' } };
    try {
        return await safeFetchBytes(url, init, maxBytes, NPM_REGISTRY_HOSTS, fetchImpl);
    } catch (e) {
        if (e instanceof HttpError && (e.status === 429 || e.status === 503)) {
            await new Promise((r) => setTimeout(r, 2_000));
            return await safeFetchBytes(url, init, maxBytes, NPM_REGISTRY_HOSTS, fetchImpl);
        }
        throw e;
    }
}

function assertPublicRegistryUrl(url: string, hosts: ReadonlySet<string>): void {
    const u = new URL(url);
    if (u.protocol !== 'https:' || u.username || u.password || (u.port !== '' && u.port !== '443') || !hosts.has(u.hostname)) {
        throw new Error(`HOST_NOT_ALLOWED: ${u.hostname}`);
    }
}

async function readCapped(res: Response, maxBytes: number): Promise<string> {
    const len = Number(res.headers.get('content-length') ?? 0);
    if (len > maxBytes) throw new Error(`RESPONSE_TOO_LARGE: ${len} bytes`);
    const reader = res.body?.getReader();
    if (!reader) return '';
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
            await reader.cancel();
            throw new Error(`RESPONSE_TOO_LARGE: > ${maxBytes} bytes`);
        }
        chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
}

/**
 * Normalizes a user-supplied APIFY_TOKEN. Returns undefined (treated as "missing", so paid tools return
 * APIFY_TOKEN_MISSING) when the value is empty or is an unfilled placeholder / unsubstituted template, e.g.
 * '', '${user_config.apify_token}' (MCPB/Smithery runners leave this when the optional setting is blank),
 * '<your-apify-token>', '{{APIFY_TOKEN}}', '$APIFY_TOKEN', '%APIFY_TOKEN%', 'undefined', 'null'.
 * The value itself is never logged or returned to the client.
 */
export function normalizeApifyToken(raw: string | undefined | null): string | undefined {
    if (raw == null) return undefined;
    let v = String(raw).trim();
    // Strip one layer of matching surrounding quotes ("..." or '...') left by some config UIs.
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) v = v.slice(1, -1).trim();
    if (!v) return undefined;
    if (v.includes('${') || v.includes('{{') || v.includes('}}')) return undefined; // unsubstituted template
    if (/^<[^>]*>$/.test(v)) return undefined; // <your-apify-token>
    if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return undefined; // $APIFY_TOKEN (unexpanded shell var)
    if (/^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)) return undefined; // %APIFY_TOKEN% (unexpanded Windows var)
    if (/^(undefined|null|none|nil|false|0|changeme|your[-_ ]?(apify[-_ ]?)?(api[-_ ]?)?token|apify[-_]token)$/i.test(v)) return undefined;
    if (/\s/.test(v)) return undefined; // tokens never contain whitespace; e.g. "paste your token here"
    return v;
}

export function getToken(): string | undefined {
    return normalizeApifyToken(process.env.APIFY_TOKEN);
}

export const MISSING_TOKEN_MESSAGE =
    'This is a paid tool. Set APIFY_TOKEN to YOUR OWN Apify API token (https://console.apify.com/settings/integrations); usage is billed to your Apify account. Free tools work without a token.';

/** Runs a public Fairquery Actor synchronously with the user's token and returns dataset items. */
export async function runActor(actorId: string, input: Record<string, unknown>, token: string): Promise<unknown[]> {
    const url = `${APIFY_BASE}/acts/${actorId}/run-sync-get-dataset-items?timeout=${ACTOR_TIMEOUT_SECS}`;
    const res = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout((ACTOR_TIMEOUT_SECS + 30) * 1000),
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(input),
    });
    const text = await readCapped(res, 50_000_000);
    let body: unknown = text;
    try {
        body = JSON.parse(text);
    } catch {
        /* keep raw text */
    }
    if (!res.ok) {
        const detail = (typeof body === 'string' ? body : JSON.stringify(body)).split(token).join('***');
        const code = res.status === 401 ? 'APIFY_TOKEN_INVALID' : res.status === 402 ? 'APIFY_PAYMENT_REQUIRED' : 'APIFY_ACTOR_RUN_FAILED';
        throw Object.assign(new Error(`Apify Actor run failed (HTTP ${res.status}): ${detail.slice(0, 1500)}`), { code, retryable: res.status >= 500 || res.status === 408 });
    }
    return Array.isArray(body) ? body : [body];
}

export async function proxyActor(actorId: string, input: Record<string, unknown>, offset = 0, limit = 1000, meta?: Record<string, unknown>): Promise<ToolResult> {
    const token = getToken();
    if (!token) return errorResult('APIFY_TOKEN_MISSING', MISSING_TOKEN_MESSAGE);
    try {
        return pagedResult(await runActor(actorId, input, token), offset, limit, { actor: actorId.replace('~', '/'), ...meta });
    } catch (e) {
        return actorError(e);
    }
}

export function actorErrorInfo(e: unknown): { code: string; message: string; retryable: boolean } {
    const err = e as { code?: string; retryable?: boolean; name?: string; message?: string };
    if (err.name === 'TimeoutError') return { code: 'APIFY_TIMEOUT', message: 'Actor run did not finish in time; retry with fewer inputs.', retryable: true };
    return { code: err.code ?? 'APIFY_ACTOR_RUN_FAILED', message: err.message ?? String(e), retryable: err.retryable ?? true };
}

export function actorError(e: unknown): ToolResult {
    const info = actorErrorInfo(e);
    return errorResult(info.code, info.message, info.retryable);
}
