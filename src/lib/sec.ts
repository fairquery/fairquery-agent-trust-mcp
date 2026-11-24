/**
 * Direct SEC EDGAR client for the free edgar_* tools.
 * Contacts only https://www.sec.gov and https://data.sec.gov, sends the Fairquery User-Agent
 * (SEC fair-access policy), throttles to at most 5 requests/second, refuses redirects, and caps response size.
 * No API key. APIFY_TOKEN is never read here.
 */
export const SEC_USER_AGENT = 'Fairquery info@getfairquery.com';
export const SEC_TICKERS_URL = 'https://www.sec.gov/files/company_tickers.json';
export const SEC_HOSTS = new Set(['www.sec.gov', 'data.sec.gov']);
export const SEC_TIMEOUT_MS = 60_000;

const CAP_TICKERS = 8_000_000;
const CAP_SUBMISSIONS = 20_000_000;
const CAP_FACTS = 80_000_000;
const CAP_FRAMES = 40_000_000;
const CAP_INDEX = 5_000_000;
const CAP_DOCUMENT = 25_000_000;
const CAP_DEFAULT = 10_000_000;

let last: number[] = [];
let chain: Promise<void> = Promise.resolve();

async function throttle(): Promise<void> {
    chain = chain.then(async () => {
        const now = Date.now();
        last = last.filter((t) => now - t < 1000);
        if (last.length >= 5) await new Promise((r) => setTimeout(r, 1005 - (now - last[0]!)));
        last.push(Date.now());
    });
    await chain;
}

export class SecHttpError extends Error {
    constructor(
        message: string,
        public status: number,
    ) {
        super(message);
        this.name = 'SecHttpError';
    }
}

/** https only, fixed SEC hosts, no userinfo, no non-default port. */
export function assertSecUrl(url: string): URL {
    let u: URL;
    try {
        u = new URL(url);
    } catch {
        throw Object.assign(new Error(`Invalid URL: ${url}`), { code: 'INVALID_URL' });
    }
    if (u.protocol !== 'https:' || u.username || u.password || (u.port !== '' && u.port !== '443') || !SEC_HOSTS.has(u.hostname)) {
        throw Object.assign(new Error(`HOST_NOT_ALLOWED: ${u.hostname || url}`), { code: 'SEC_FETCH_FAILED' });
    }
    return u;
}

function capFor(url: string): number {
    const p = new URL(url).pathname;
    if (p.endsWith('/files/company_tickers.json')) return CAP_TICKERS;
    if (p.includes('/companyfacts/')) return CAP_FACTS;
    if (p.includes('/frames/')) return CAP_FRAMES;
    if (p.includes('/submissions/')) return CAP_SUBMISSIONS;
    if (/-index\.html?$/i.test(p)) return CAP_INDEX;
    if (p.includes('/Archives/')) return CAP_DOCUMENT;
    return CAP_DEFAULT;
}

async function readCapped(res: Response, maxBytes: number): Promise<string> {
    const len = Number(res.headers.get('content-length') ?? 0);
    if (len > maxBytes) throw Object.assign(new Error(`RESPONSE_TOO_LARGE: ${len} bytes`), { code: 'SEC_FETCH_FAILED' });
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
            throw Object.assign(new Error(`RESPONSE_TOO_LARGE: > ${maxBytes} bytes`), { code: 'SEC_FETCH_FAILED' });
        }
        chunks.push(value);
    }
    return Buffer.concat(chunks).toString('utf8');
}

async function secFetch(url: string, accept: string, attempt = 0): Promise<{ text: string; contentType: string }> {
    const u = assertSecUrl(url);
    await throttle();
    const res = await fetch(u, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(SEC_TIMEOUT_MS),
        headers: { 'User-Agent': SEC_USER_AGENT, Accept: accept },
    });
    if ((res.status === 429 || res.status === 503) && attempt < 3) {
        await res.body?.cancel().catch(() => undefined);
        await new Promise((r) => setTimeout(r, 1000 * (attempt + 1) * 2));
        return secFetch(url, accept, attempt + 1);
    }
    if (!res.ok) {
        await res.body?.cancel().catch(() => undefined);
        throw new SecHttpError(`SEC HTTP ${res.status} for ${u.origin}${u.pathname}`, res.status);
    }
    const text = await readCapped(res, capFor(url));
    return { text, contentType: res.headers.get('content-type') ?? '' };
}

export async function secJson<T>(url: string): Promise<T> {
    const { text } = await secFetch(url, 'application/json');
    try {
        return JSON.parse(text) as T;
    } catch {
        throw Object.assign(new Error(`SEC response was not JSON for ${url}`), { code: 'SEC_FETCH_FAILED' });
    }
}

export async function secText(url: string): Promise<{ text: string; contentType: string }> {
    return secFetch(url, 'text/html,text/plain,*/*');
}

export const padCik = (c: string | number): string => String(c).replace(/\D/g, '').padStart(10, '0');

/** A single filing-folder file name. Rejects paths, queries and empty strings. */
export function safeFilingFileName(name: string): string | undefined {
    if (!/^[A-Za-z0-9][A-Za-z0-9._~-]{0,180}$/.test(name)) return undefined;
    return name;
}

export type TickerEntry = { cik_str: number; ticker: string; title: string };

let tickerCache: { at: number; rows: TickerEntry[] } | undefined;
let tickerInflight: Promise<TickerEntry[]> | undefined;

export async function loadTickers(): Promise<TickerEntry[]> {
    if (tickerCache && Date.now() - tickerCache.at < 6 * 3600_000) return tickerCache.rows;
    if (!tickerInflight) {
        tickerInflight = (async () => {
            try {
                const rows = Object.values(await secJson<Record<string, TickerEntry>>(SEC_TICKERS_URL));
                tickerCache = { at: Date.now(), rows };
                return rows;
            } finally {
                tickerInflight = undefined;
            }
        })();
    }
    return tickerInflight;
}

/**
 * Resolves a ticker, CIK or name fragment to a 10-digit CIK.
 * An all-digit query is always returned as a CIK (so filers without a ticker still work).
 * A ticker or name that is not in the SEC ticker map returns undefined.
 */
export async function resolveCik(query: string): Promise<{ cik: string; ticker?: string; name?: string } | undefined> {
    const q = query.trim();
    const rows = await loadTickers();
    if (/^\d{1,10}$/.test(q)) {
        const hit = rows.find((r) => r.cik_str === Number(q));
        return { cik: padCik(q), ticker: hit?.ticker, name: hit?.title };
    }
    const up = q.toUpperCase();
    const hit = rows.find((r) => r.ticker.toUpperCase() === up) ?? rows.find((r) => r.title.toUpperCase().includes(up));
    return hit ? { cik: padCik(hit.cik_str), ticker: hit.ticker, name: hit.title } : undefined;
}

/** Small HTML to text converter for filing documents. */
export function htmlToText(html: string): string {
    return html
        .replace(/<(script|style|head)[\s\S]*?<\/\1>/gi, ' ')
        .replace(/<ix:header[\s\S]*?<\/ix:header>/gi, ' ')
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<\/(p|div|tr|li|h[1-6]|table)>/gi, '\n')
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;|&#160;|&#xa0;/gi, ' ')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&#39;|&#8217;|&rsquo;/g, "'")
        .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
        .replace(/[ \t\r\f\v]+/g, ' ')
        .replace(/ *\n */g, '\n')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
}

export function isMarkup(contentType: string, url: string): boolean {
    const path = url.split('?')[0]!.toLowerCase();
    return /html|xml/i.test(contentType) || /\.(html?|xml|xbrl)$/.test(path);
}

/** Clears the ticker cache and the throttle window. Tests only. */
export function resetSecStateForTests(): void {
    tickerCache = undefined;
    tickerInflight = undefined;
    last = [];
    chain = Promise.resolve();
}
