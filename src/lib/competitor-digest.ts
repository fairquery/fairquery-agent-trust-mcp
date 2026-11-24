/**
 * Paid competitor digest. The Actor runs in the caller's Apify account.
 * Baselines live in a named key-value store there. Nothing is addressed to a Fairquery host.
 */
export const COMPETITOR_ACTOR_ID = 'fairquery~competitor-change-tracker';
export const COMPETITOR_ACTOR_SLUG = 'fairquery/competitor-change-tracker';
export const COMPETITOR_STORE_PREFIX = 'fairquery-competitor-tracker';

const PAGE_TYPES = ['pricing', 'product', 'terms', 'privacy', 'careers', 'changelog', 'blog'] as const;
export type CompetitorPageType = (typeof PAGE_TYPES)[number];

export interface CompetitorPage {
    url: string;
    type?: string;
    label?: string;
    cssSelector?: string;
}

export interface CompetitorDigestArgs {
    watchlist?: string;
    domains?: string[];
    urls?: string[];
    pages?: CompetitorPage[];
    pageTypes?: string[];
    digestJobs?: boolean;
    digestTech?: boolean;
    minSeverity?: 'low' | 'medium' | 'high';
    renderJs?: 'never' | 'auto' | 'always';
    cssSelector?: string;
    resetBaseline?: boolean;
}

export function sanitizeWatchlistName(raw: string): string {
    return raw
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
}

export function resolveWatchlist(raw: string | undefined): { ok: true; name: string; store: string } | { ok: false; message: string } {
    const trimmed = (raw ?? '').trim();
    if (!trimmed || trimmed.toLowerCase() === 'default') {
        return { ok: true, name: 'default', store: COMPETITOR_STORE_PREFIX };
    }
    const name = sanitizeWatchlistName(trimmed);
    if (!name) return { ok: false, message: 'Watchlist name needs at least one letter or digit. The default name is "default".' };
    return { ok: true, name, store: `${COMPETITOR_STORE_PREFIX}-${name}` };
}

export function buildCompetitorDigestInput(args: CompetitorDigestArgs, watch: { name: string; store: string }): Record<string, unknown> {
    const input: Record<string, unknown> = {
        mode: 'digest',
        watchlistName: watch.name,
        stateStoreName: watch.store,
    };
    if (args.domains?.length) input.domains = args.domains;
    if (args.urls?.length) input.urls = args.urls;
    if (args.pages?.length) input.pages = args.pages.map((p) => dropEmpty({ url: p.url, type: p.type, label: p.label, cssSelector: p.cssSelector }));
    if (args.pageTypes?.length) input.pageTypes = args.pageTypes;
    if (args.digestJobs !== undefined) input.digestJobs = args.digestJobs;
    if (args.digestTech !== undefined) input.digestTech = args.digestTech;
    if (args.minSeverity) input.minSeverity = args.minSeverity;
    if (args.renderJs) input.renderJs = args.renderJs;
    if (args.cssSelector) input.cssSelector = args.cssSelector;
    if (args.resetBaseline === true) input.resetBaseline = true;
    return input;
}

/** Digest rows, plus error rows so a failed domain is not dropped. Other Actor rows are left out. */
export function selectDigestRows(items: unknown[]): Record<string, unknown>[] {
    const out: Record<string, unknown>[] = [];
    for (const item of items) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
        const row = item as Record<string, unknown>;
        if (row.type === 'digest' || row.type === 'error' || row.change_kind === 'digest') out.push(row);
    }
    return out;
}

export function competitorTargetError(args: CompetitorDigestArgs): string | null {
    const targets = [...(args.domains ?? []), ...(args.urls ?? []), ...(args.pages ?? []).map((p) => p.url)];
    if (!targets.length) return 'Provide domains, urls, or pages.';
    for (const domain of args.domains ?? []) {
        if (!isPublicDomain(domain)) return `Domain "${domain.slice(0, 80)}" is not a public hostname.`;
    }
    for (const url of [...(args.urls ?? []), ...(args.pages ?? []).map((p) => p.url)]) {
        const problem = publicHttpsProblem(url);
        if (problem) return problem;
    }
    return null;
}

function isPublicDomain(raw: string): boolean {
    const host = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) return false;
    return !isBlockedHost(host);
}

function publicHttpsProblem(raw: string): string | null {
    let u: URL;
    try {
        u = new URL(raw);
    } catch {
        return `URL "${raw.slice(0, 80)}" is not a URL.`;
    }
    if (u.protocol !== 'https:' || u.username || u.password) return `URL "${raw.slice(0, 80)}" must be https with no userinfo.`;
    if (isBlockedHost(u.hostname.toLowerCase()) || isPrivateAddress(u.hostname)) return `URL host "${u.hostname}" is not a public host.`;
    return null;
}

function isBlockedHost(host: string): boolean {
    const h = host.replace(/^\[|\]$/g, '').toLowerCase();
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
    if (h === 'metadata.google.internal' || h === '::1' || h === '0.0.0.0') return true;
    return false;
}

function isPrivateAddress(host: string): boolean {
    const h = host.replace(/^\[|\]$/g, '');
    if (h.includes(':')) {
        const lower = h.toLowerCase();
        if (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) return true;
        return false;
    }
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
    if (!m) return false;
    const n = m.slice(1).map((x) => Number(x));
    if (n.some((x) => x > 255)) return true;
    const [a, b] = n as [number, number, number, number];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
}

function dropEmpty(obj: Record<string, string | undefined>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj)) if (v) out[k] = v;
    return out;
}

export function isAllowedPageType(value: string): value is CompetitorPageType {
    return (PAGE_TYPES as readonly string[]).includes(value);
}
