/**
 * Registry responses include maintainer and author emails. Those addresses are not copied into
 * tool output, manifest text we keep, or anything sent onward. Callers still send an identifying
 * User-Agent on the request itself (see REGISTRY_USER_AGENT in common.ts).
 */
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;

const DROP_KEYS = new Set([
    'email',
    'e-mail',
    'author',
    'authors',
    'author_email',
    'maintainer',
    'maintainers',
    'maintainer_email',
    'contributors',
    'contributor',
    '_npmuser',
    'npmuser',
    'users',
]);

export function redactEmails(text: string): string {
    return text.replace(EMAIL, '[redacted-email]');
}

/** Deep-copy JSON, dropping maintainer/author fields and redacting any email left in a string. */
export function stripMaintainerPii(value: unknown): unknown {
    return walk(value);
}

function walk(value: unknown): unknown {
    if (typeof value === 'string') return redactEmails(value);
    if (typeof value !== 'object' || value === null) return value;
    if (Array.isArray(value)) return value.map((item) => walk(item));
    const out: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
        const lower = key.toLowerCase();
        if (DROP_KEYS.has(lower) || lower.endsWith('email') || lower.endsWith('_email')) continue;
        out[key] = walk(child);
    }
    return out;
}
