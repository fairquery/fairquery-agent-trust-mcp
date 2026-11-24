/**
 * Free "should I install this?" verdict for npm and PyPI.
 * OSV.dev supplies advisory IDs (including MAL-). The public registry supplies versions,
 * license, deprecation and publish time. Requests are serial. Emails are not returned.
 * malicious is true only when an OSV id starts with MAL-. This is not a guarantee.
 */
import { HttpError, NPM_REGISTRY_HOSTS, PYPI_HOSTS, registryGetJson, safeFetchJson } from '../common.js';
import { ageDays, licenseString, npmRegistryUrl } from './mcp-precheck.js';
import { redactEmails } from './registry-privacy.js';

export const INSTALL_DISCLAIMER =
    'Not a guarantee. malicious is true only when OSV publishes a MAL- record for the version that was checked. A passing verdict is not a promise the package is safe to install.';

export const MAX_INSTALL_PACKAGES = 50;
const MAX_ADVISORY_FETCHES = 80;
const OSV_API = 'https://api.osv.dev/v1';
const NPM_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,80}$/;

export type InstallEcosystem = 'npm' | 'PyPI';
export type InstallVerdict = 'install' | 'pin' | 'block' | 'not_assessed';

export interface InstallPackageInput {
    ecosystem: InstallEcosystem;
    name: string;
    version?: string;
}

export interface InstallRow {
    type: 'install_verdict';
    ecosystem: InstallEcosystem;
    name: string;
    version: string | null;
    verdict: InstallVerdict;
    why: string[];
    pin_to: string | null;
    fix_command: string | null;
    malicious: boolean | null;
    deprecated: boolean | null;
    license: string | null;
    published_days_ago: number | null;
    advisories: string[];
}

export interface RegistryView {
    found: boolean;
    versions: string[];
    /** Versions we will consider pinning to (published, parsed, not fully yanked). */
    pinCandidates: string[];
    latest: string | null;
    canonicalName: string | null;
    license: string | null;
    deprecated: boolean;
    deprecationMessage: string | null;
    publishedAt: string | null;
    versionFound: boolean;
    /** Registry transport failure. found stays false. */
    fetchError: string | null;
}

export interface OsvEvent {
    introduced?: string;
    fixed?: string;
    last_affected?: string;
    limit?: string;
}
export interface OsvAdvisory {
    id: string;
    affected?: {
        package?: { ecosystem?: string; name?: string };
        ranges?: { type?: string; events?: OsvEvent[] }[];
        versions?: string[];
    }[];
}

export interface InstallNet {
    getJson(url: string, hosts: ReadonlySet<string>): Promise<unknown>;
    postJson(url: string, body: unknown): Promise<unknown>;
}

const defaultNet: InstallNet = {
    getJson: (url, hosts) => registryGetJson(url, hosts),
    postJson: (url, body) =>
        safeFetchJson(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'User-Agent': 'Fairquery (info@getfairquery.com)' },
            body: JSON.stringify(body),
        }),
};

export interface Work {
    input: InstallPackageInput;
    registry: RegistryView;
    version: string | null;
    ids: string[];
    advisories: OsvAdvisory[];
    osvError: string | null;
    missingAdvisory: boolean;
}

export async function assessInstallPackages(packages: InstallPackageInput[], opts?: { net?: InstallNet; now?: number }): Promise<InstallRow[]> {
    const net = opts?.net ?? defaultNet;
    const now = opts?.now ?? Date.now();
    const works: Work[] = [];
    for (const input of packages) {
        const registry = await readRegistry(input, net);
        const version = resolveVersion(input, registry);
        works.push({ input, registry, version, ids: [], advisories: [], osvError: null, missingAdvisory: false });
    }

    const queries: { package: { ecosystem: string; name: string }; version?: string }[] = [];
    const queryIndex: number[] = [];
    for (let i = 0; i < works.length; i++) {
        const w = works[i]!;
        if (!validName(w.input)) continue;
        if (w.version) {
            queries.push({ package: { ecosystem: osvEcosystem(w.input.ecosystem), name: osvName(w) }, version: w.version });
            queryIndex.push(i);
        } else if (!w.registry.found && !w.registry.fetchError) {
            queries.push({ package: { ecosystem: osvEcosystem(w.input.ecosystem), name: w.input.name } });
            queryIndex.push(i);
        }
    }
    if (queries.length) {
        try {
            const body = (await net.postJson(`${OSV_API}/querybatch`, { queries })) as { results?: { vulns?: { id?: string }[] }[] };
            const results = body.results ?? [];
            queryIndex.forEach((wi, k) => {
                works[wi]!.ids = [...new Set((results[k]?.vulns ?? []).map((v) => v.id).filter((id): id is string => typeof id === 'string' && id.length > 0))];
            });
        } catch (e) {
            const message = e instanceof Error ? e.message : String(e);
            for (const wi of queryIndex) works[wi]!.osvError = message;
        }
    }

    await attachAdvisories(works, net);

    const rows = works.map((w) => decideInstall(w, now));
    await confirmPins(works, rows, net, now);
    return rows;
}

async function readRegistry(input: InstallPackageInput, net: InstallNet): Promise<RegistryView> {
    const empty = emptyRegistry();
    if (!validName(input)) return empty;
    const url = input.ecosystem === 'npm' ? npmRegistryUrl(input.name) : pypiJsonUrl(input.name);
    const hosts = input.ecosystem === 'npm' ? NPM_REGISTRY_HOSTS : PYPI_HOSTS;
    if (input.ecosystem === 'PyPI' && !/^\/pypi\/[^/]+\/json$/.test(new URL(url).pathname)) return empty;
    try {
        const doc = await net.getJson(url, hosts);
        return input.ecosystem === 'npm' ? readNpmRegistry(doc, input.version ?? null) : readPypiRegistry(doc, input.version ?? null);
    } catch (e) {
        if (e instanceof HttpError && e.status === 404) return empty;
        return { ...empty, fetchError: e instanceof Error ? e.message : String(e) };
    }
}

function emptyRegistry(): RegistryView {
    return {
        found: false, versions: [], pinCandidates: [], latest: null, canonicalName: null, license: null,
        deprecated: false, deprecationMessage: null, publishedAt: null, versionFound: false, fetchError: null,
    };
}

export function pypiJsonUrl(name: string): string {
    return `https://pypi.org/pypi/${encodeURIComponent(name)}/json`;
}

export function readNpmRegistry(doc: unknown, requested: string | null): RegistryView {
    const empty = emptyRegistry();
    if (!doc || typeof doc !== 'object') return { ...empty, fetchError: 'npm registry returned an unexpected document' };
    const o = doc as Record<string, unknown>;
    const versionsObj = o.versions && typeof o.versions === 'object' ? (o.versions as Record<string, Record<string, unknown>>) : {};
    const versions = Object.keys(versionsObj).filter((v) => parseGeneric('npm', v));
    const tags = o['dist-tags'] && typeof o['dist-tags'] === 'object' ? (o['dist-tags'] as Record<string, unknown>) : {};
    const latest = typeof tags.latest === 'string' ? tags.latest : null;
    const time = o.time && typeof o.time === 'object' ? (o.time as Record<string, unknown>) : {};
    const assessed = requested ?? latest;
    const verDoc = assessed && versionsObj[assessed] && typeof versionsObj[assessed] === 'object' ? versionsObj[assessed] : null;
    const deprecatedRaw = verDoc && typeof verDoc.deprecated === 'string' ? verDoc.deprecated.trim() : '';
    const license = redactLicense(licenseString(verDoc?.license) ?? licenseString(o.license));
    const publishedAt = assessed && typeof time[assessed] === 'string' ? (time[assessed] as string) : null;
    return {
        found: versions.length > 0,
        versions,
        pinCandidates: versions.filter((v) => !isPrerelease('npm', v)),
        latest,
        canonicalName: typeof o.name === 'string' ? o.name : null,
        license,
        deprecated: deprecatedRaw.length > 0,
        deprecationMessage: deprecatedRaw ? redactEmails(deprecatedRaw).slice(0, 160) : null,
        publishedAt,
        versionFound: Boolean(assessed && Object.prototype.hasOwnProperty.call(versionsObj, assessed)),
        fetchError: null,
    };
}

export function readPypiRegistry(doc: unknown, requested: string | null): RegistryView {
    const empty = emptyRegistry();
    if (!doc || typeof doc !== 'object') return { ...empty, fetchError: 'PyPI returned an unexpected document' };
    const o = doc as Record<string, unknown>;
    const info = o.info && typeof o.info === 'object' ? (o.info as Record<string, unknown>) : {};
    const releases = o.releases && typeof o.releases === 'object' ? (o.releases as Record<string, unknown>) : {};
    const versions: string[] = [];
    const pinCandidates: string[] = [];
    for (const [version, files] of Object.entries(releases)) {
        if (!Array.isArray(files) || files.length === 0 || !parseGeneric('PyPI', version)) continue;
        versions.push(version);
        const yanked = files.every((f) => Boolean(f && typeof f === 'object' && (f as { yanked?: unknown }).yanked === true));
        if (!yanked && !isPrerelease('PyPI', version)) pinCandidates.push(version);
    }
    const latest = typeof info.version === 'string' ? info.version : null;
    const assessed = requested ?? latest;
    const licenseRaw = typeof info.license_expression === 'string' && info.license_expression.trim().length <= 80
        ? info.license_expression.trim()
        : typeof info.license === 'string' && info.license.trim().length > 0 && info.license.trim().length <= 80
            ? info.license.trim()
            : null;
    const files = assessed && Array.isArray(releases[assessed]) ? (releases[assessed] as Record<string, unknown>[]) : [];
    const yanked = files.length > 0 && files.every((f) => f && typeof f === 'object' && f.yanked === true);
    const publishedAt = earliestUpload(files);
    return {
        found: versions.length > 0,
        versions,
        pinCandidates,
        latest,
        canonicalName: typeof info.name === 'string' ? info.name : null,
        license: redactLicense(licenseRaw),
        deprecated: yanked || (assessed === latest && info.yanked === true),
        deprecationMessage: yanked ? 'Every file for this version is yanked.' : null,
        publishedAt,
        versionFound: Boolean(assessed && Array.isArray(releases[assessed]) && (releases[assessed] as unknown[]).length > 0),
        fetchError: null,
    };
}

function earliestUpload(files: Record<string, unknown>[]): string | null {
    let best: string | null = null;
    for (const f of files) {
        const iso = typeof f.upload_time_iso_8601 === 'string' ? f.upload_time_iso_8601 : typeof f.upload_time === 'string' ? f.upload_time : null;
        if (!iso) continue;
        if (!best || Date.parse(iso) < Date.parse(best)) best = iso;
    }
    return best;
}

function redactLicense(value: string | null): string | null {
    if (!value) return null;
    return redactEmails(value).slice(0, 80);
}

export function decideInstall(work: Work, now: number): InstallRow {
    const { input, registry } = work;
    const base = {
        type: 'install_verdict' as const,
        ecosystem: input.ecosystem,
        name: input.name,
        version: work.version,
        pin_to: null,
        fix_command: null,
        malicious: null as boolean | null,
        deprecated: registry.found ? registry.deprecated : null,
        license: registry.license,
        published_days_ago: registry.publishedAt ? ageDays(registry.publishedAt, now) : null,
        advisories: [...work.ids],
    };
    if (!validName(input)) {
        return { ...base, version: input.version ?? null, verdict: 'not_assessed', why: [`"${input.name.slice(0, 80)}" is not a ${input.ecosystem} package name, so it was not assessed. Do not install it on this result.`], deprecated: null, license: null, published_days_ago: null, advisories: [] };
    }
    const mal = work.ids.find((id) => id.startsWith('MAL-'));
    if (mal) {
        return {
            ...base,
            verdict: 'block',
            malicious: true,
            why: trimWhy([
                `OSV ${mal} marks ${input.name}${work.version ? `@${work.version}` : ''} as malicious.`,
                ...flagWhy(base, registry.deprecationMessage),
            ]),
        };
    }
    if (work.osvError) {
        return { ...base, verdict: 'not_assessed', malicious: null, why: [`OSV could not be reached (${work.osvError.slice(0, 180)}). This package was not assessed. Do not install it on this result.`] };
    }
    if (registry.fetchError) {
        return { ...base, verdict: 'not_assessed', why: [`The public ${registryLabel(input.ecosystem)} registry could not be read (${registry.fetchError.slice(0, 180)}). This package was not assessed. Do not install it on this result.`] };
    }
    if (!registry.found || !work.version || !registry.versionFound) {
        return {
            ...base,
            verdict: 'not_assessed',
            version: work.version,
            why: [`${input.name}${input.version ? `@${input.version}` : ''} was not found on the public ${registryLabel(input.ecosystem)} registry, so it was not assessed. Do not install it on this result.`],
        };
    }
    if (work.missingAdvisory) {
        return { ...base, verdict: 'not_assessed', malicious: false, why: ['An OSV advisory could not be read, so this package was not assessed. Do not install it on this result.'] };
    }

    const affected = work.advisories.filter((a) => advisoryAffects(work.version!, a, input.ecosystem, osvName(work)));
    const affectedIds = affected.map((a) => a.id);
    const flags = flagWhy(base, registry.deprecationMessage);
    if (!affected.length) {
        return { ...base, verdict: 'install', malicious: false, why: trimWhy(flags) };
    }
    const safe = safeVersions(work, input.ecosystem);
    const cmp = (a: string, b: string) => compareVersions(input.ecosystem, a, b);
    const gte = safe.filter((v) => cmp(v, work.version!) >= 0).sort(cmp);
    const latestSafe = [...safe].sort(cmp).at(-1) ?? null;
    const pinTo = gte[0] ?? latestSafe;
    if (!pinTo) {
        return {
            ...base,
            verdict: 'block',
            malicious: false,
            why: trimWhy([
                `OSV ${idList(affectedIds)} affects ${work.version} and no non-vulnerable version is published.`,
                ...flagWhy(base, registry.deprecationMessage),
            ]),
        };
    }
    return {
        ...base,
        verdict: 'pin',
        malicious: false,
        pin_to: pinTo,
        fix_command: fixCommand(input.ecosystem, input.name, pinTo),
        why: trimWhy([
            `OSV ${idList(affectedIds)} affects ${work.version}. Pin to ${pinTo}, the ${gte[0] ? 'lowest non-vulnerable version at or above the one you asked about' : 'latest non-vulnerable version'}.`,
            ...flagWhy(base, registry.deprecationMessage),
        ]),
    };
}

function flagWhy(row: { version: string | null; deprecated: boolean | null; published_days_ago: number | null }, deprecationMessage: string | null): string[] {
    const why: string[] = [];
    if (row.deprecated) {
        const extra = deprecationMessage ? ` ${deprecationMessage}` : '';
        why.push(`The registry marks ${row.version ?? 'this version'} deprecated.${extra}`.trim());
    }
    if (row.published_days_ago !== null && row.published_days_ago < 7) {
        why.push(`Version ${row.version ?? ''} was published ${row.published_days_ago} day${row.published_days_ago === 1 ? '' : 's'} ago, which is under 7 days.`.replace('  ', ' '));
    }
    return why;
}

function trimWhy(why: string[]): string[] {
    const out: string[] = [];
    for (const line of why) {
        const text = line.replace(/\s+/g, ' ').trim();
        if (!text || out.includes(text)) continue;
        out.push(text.slice(0, 400));
        if (out.length >= 6) break;
    }
    return out;
}

function idList(ids: string[]): string {
    const shown = ids.slice(0, 3).join(', ');
    return ids.length > 3 ? `${ids.length} advisories (${shown})` : shown;
}

function safeVersions(work: Work, ecosystem: InstallEcosystem): string[] {
    const name = osvName(work);
    const allowPre = work.version ? isPrerelease(ecosystem, work.version) : false;
    const pool = allowPre ? work.registry.versions : work.registry.pinCandidates;
    return pool.filter((v) => !work.advisories.some((a) => advisoryAffects(v, a, ecosystem, name)));
}

export function advisoryAffects(version: string, advisory: OsvAdvisory, ecosystem: InstallEcosystem, name: string): boolean {
    for (const aff of advisory.affected ?? []) {
        const pkg = aff.package;
        if (!pkg?.ecosystem || !pkg.name) continue;
        if (pkg.ecosystem !== osvEcosystem(ecosystem)) continue;
        if (!samePackage(ecosystem, pkg.name, name)) continue;
        if (aff.versions?.includes(version)) return true;
        for (const range of aff.ranges ?? []) {
            if (range.type && range.type !== 'ECOSYSTEM' && range.type !== 'SEMVER') continue;
            if (inOsvRange(version, range.events ?? [], ecosystem)) return true;
        }
    }
    return false;
}

function inOsvRange(version: string, events: OsvEvent[], ecosystem: InstallEcosystem): boolean {
    const ordered = [...events].sort((a, b) => compareVersions(ecosystem, eventVersion(a), eventVersion(b)));
    let affected = false;
    for (const ev of ordered) {
        if (ev.introduced !== undefined) {
            if (ev.introduced === '0' || compareVersions(ecosystem, version, ev.introduced) >= 0) affected = true;
        } else if (ev.fixed !== undefined) {
            if (compareVersions(ecosystem, version, ev.fixed) >= 0) affected = false;
        } else if (ev.last_affected !== undefined) {
            if (compareVersions(ecosystem, version, ev.last_affected) > 0) affected = false;
        } else if (ev.limit !== undefined) {
            if (compareVersions(ecosystem, version, ev.limit) >= 0) affected = false;
        }
    }
    return affected;
}

function eventVersion(ev: OsvEvent): string {
    return ev.introduced ?? ev.fixed ?? ev.last_affected ?? ev.limit ?? '0';
}

async function attachAdvisories(works: Work[], net: InstallNet): Promise<void> {
    const need = new Set<string>();
    for (const w of works) {
        if (w.osvError) continue;
        for (const id of w.ids) if (!id.startsWith('MAL-')) need.add(id);
    }
    const ids = [...need];
    const dropped = new Set(ids.slice(MAX_ADVISORY_FETCHES));
    const got = new Map<string, OsvAdvisory>();
    for (const id of ids.slice(0, MAX_ADVISORY_FETCHES)) {
        try {
            const doc = (await net.getJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`, new Set(['api.osv.dev']))) as OsvAdvisory;
            if (doc && typeof doc === 'object' && typeof doc.id === 'string') got.set(id, doc);
        } catch {
            /* missing body: the package that needed this id is not assessed */
        }
    }
    for (const w of works) {
        if (w.osvError) continue;
        for (const id of w.ids) {
            if (id.startsWith('MAL-')) continue;
            const doc = got.get(id);
            if (!doc || dropped.has(id)) w.missingAdvisory = true;
            else w.advisories.push(doc);
        }
    }
}

async function confirmPins(works: Work[], rows: InstallRow[], net: InstallNet, now: number): Promise<void> {
    const pending = rows
        .map((row, i) => ({ row, i }))
        .filter((x) => x.row.verdict === 'pin' && x.row.pin_to && !works[x.i]!.osvError);
    if (!pending.length) return;
    const queries = pending.map((x) => ({
        package: { ecosystem: osvEcosystem(x.row.ecosystem), name: osvName(works[x.i]!) },
        version: x.row.pin_to as string,
    }));
    let results: { vulns?: { id?: string }[] }[] = [];
    try {
        const body = (await net.postJson(`${OSV_API}/querybatch`, { queries })) as { results?: { vulns?: { id?: string }[] }[] };
        results = body.results ?? [];
    } catch (e) {
        const message = e instanceof Error ? e.message : String(e);
        for (const x of pending) {
            rows[x.i] = {
                ...x.row,
                verdict: 'not_assessed',
                pin_to: null,
                fix_command: null,
                malicious: null,
                why: [`OSV could not be reached while checking the pin version (${message.slice(0, 160)}). This package was not assessed. Do not install it on this result.`],
            };
        }
        return;
    }
    const extraIds = new Set<string>();
    pending.forEach((x, k) => {
        for (const v of results[k]?.vulns ?? []) if (v.id && !v.id.startsWith('MAL-') && !works[x.i]!.advisories.some((a) => a.id === v.id)) extraIds.add(v.id);
    });
    const extra = new Map<string, OsvAdvisory>();
    for (const id of extraIds) {
        try {
            const doc = (await net.getJson(`${OSV_API}/vulns/${encodeURIComponent(id)}`, new Set(['api.osv.dev']))) as OsvAdvisory;
            if (doc && typeof doc === 'object' && typeof doc.id === 'string') extra.set(id, doc);
            else works[pending.find((p) => (results[pending.indexOf(p)]?.vulns ?? []).some((v) => v.id === id))?.i ?? 0]!.missingAdvisory = true;
        } catch {
            for (const x of pending) {
                const ids = (results[pending.indexOf(x)]?.vulns ?? []).map((v) => v.id);
                if (ids.includes(id)) works[x.i]!.missingAdvisory = true;
            }
        }
    }
    for (let k = 0; k < pending.length; k++) {
        const x = pending[k]!;
        const ids = (results[k]?.vulns ?? []).map((v) => v.id).filter((id): id is string => typeof id === 'string');
        if (ids.some((id) => id.startsWith('MAL-'))) {
            const mal = ids.find((id) => id.startsWith('MAL-'))!;
            rows[x.i] = { ...x.row, verdict: 'block', malicious: true, pin_to: null, fix_command: null, advisories: [...new Set([...x.row.advisories, ...ids])], why: [`OSV ${mal} marks the pin candidate as malicious.`] };
            continue;
        }
        if (!ids.length) continue;
        const work = works[x.i]!;
        const merged: Work = {
            ...work,
            ids: [...new Set([...work.ids, ...ids])],
            advisories: [...work.advisories, ...ids.map((id) => extra.get(id)).filter((a): a is OsvAdvisory => Boolean(a))],
        };
        if (ids.some((id) => !id.startsWith('MAL-') && !merged.advisories.some((a) => a.id === id))) merged.missingAdvisory = true;
        const again = decideInstall(merged, now);
        if (again.verdict === 'pin' && again.pin_to && again.pin_to !== x.row.pin_to) {
            const checked = await pinIsClean(work, again.pin_to, net);
            if (checked === 'clean') rows[x.i] = again;
            else if (checked === 'malicious') {
                rows[x.i] = { ...again, verdict: 'block', malicious: true, pin_to: null, fix_command: null, why: [`OSV MAL- marks ${again.pin_to} as malicious.`] };
            } else if (checked === 'unknown') {
                rows[x.i] = { ...again, verdict: 'not_assessed', pin_to: null, fix_command: null, malicious: null, why: ['OSV could not confirm a non-vulnerable pin, so this package was not assessed. Do not install it on this result.'] };
            } else {
                rows[x.i] = { ...again, verdict: 'block', pin_to: null, fix_command: null, why: trimWhy([`OSV still reports an advisory above ${x.row.version}. No non-vulnerable pin was confirmed.`, ...again.why]) };
            }
        } else {
            rows[x.i] = again.verdict === 'pin' && again.pin_to === x.row.pin_to && ids.length
                ? { ...again, verdict: 'block', pin_to: null, fix_command: null, why: trimWhy([`The pin candidate ${x.row.pin_to} is still named by OSV. No non-vulnerable pin was confirmed.`, ...again.why]) }
                : again;
        }
    }
}

async function pinIsClean(work: Work, version: string, net: InstallNet): Promise<'clean' | 'vulnerable' | 'malicious' | 'unknown'> {
    try {
        const body = (await net.postJson(`${OSV_API}/querybatch`, {
            queries: [{ package: { ecosystem: osvEcosystem(work.input.ecosystem), name: osvName(work) }, version }],
        })) as { results?: { vulns?: { id?: string }[] }[] };
        const ids = (body.results?.[0]?.vulns ?? []).map((v) => v.id).filter((id): id is string => typeof id === 'string');
        if (ids.some((id) => id.startsWith('MAL-'))) return 'malicious';
        return ids.length ? 'vulnerable' : 'clean';
    } catch {
        return 'unknown';
    }
}

function resolveVersion(input: InstallPackageInput, registry: RegistryView): string | null {
    if (input.version) return input.version;
    return registry.latest;
}

function validName(input: InstallPackageInput): boolean {
    if (input.ecosystem === 'npm') return NPM_NAME.test(input.name);
    return PYPI_NAME.test(input.name) && input.name.length <= 214;
}

function osvEcosystem(ecosystem: InstallEcosystem): string {
    return ecosystem === 'npm' ? 'npm' : 'PyPI';
}

function osvName(work: Work): string {
    return work.registry.canonicalName ?? work.input.name;
}

function registryLabel(ecosystem: InstallEcosystem): string {
    return ecosystem === 'npm' ? 'npm' : 'PyPI';
}

export function fixCommand(ecosystem: InstallEcosystem, name: string, version: string): string | null {
    if (!SAFE_VERSION.test(version)) return null;
    if (ecosystem === 'npm') {
        if (!NPM_NAME.test(name)) return null;
        return `npm i ${name}@${version}`;
    }
    if (!PYPI_NAME.test(name)) return null;
    return `pip install ${name}==${version}`;
}

interface Parsed {
    epoch: number;
    release: number[];
    pre: [number, number] | null;
    post: number | null;
    dev: number | null;
    semverPre: string[] | null;
}

export function compareVersions(ecosystem: InstallEcosystem, a: string, b: string): number {
    if (a === b) return 0;
    if (a === '0') return -1;
    if (b === '0') return 1;
    const pa = parseGeneric(ecosystem, a);
    const pb = parseGeneric(ecosystem, b);
    if (pa && pb) return compareParsed(pa, pb);
    if (pa) return 1;
    if (pb) return -1;
    return a < b ? -1 : 1;
}

export function isPrerelease(ecosystem: InstallEcosystem, version: string): boolean {
    const p = parseGeneric(ecosystem, version);
    if (!p) return false;
    if (p.semverPre && p.semverPre.length) return true;
    return p.pre !== null || p.dev !== null;
}

function parseGeneric(ecosystem: InstallEcosystem, version: string): Parsed | null {
    return ecosystem === 'PyPI' ? parsePep(version) : parseSemver(version);
}

function parseSemver(input: string): Parsed | null {
    const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(input.trim());
    if (!m) return null;
    return {
        epoch: 0,
        release: [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)],
        pre: null,
        post: null,
        dev: null,
        semverPre: m[4] ? m[4].split('.') : null,
    };
}

function parsePep(input: string): Parsed | null {
    let v = input.trim().replace(/_/g, '').toLowerCase();
    if (v.startsWith('v')) v = v.slice(1);
    const m = /^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|preview)[-_.]?(\d*))?(?:[-_.]?(post|rev|r)[-_.]?(\d+))?(?:[-_.]?dev[-_.]?(\d+))?$/.exec(v);
    if (!m || m[0] !== v) return null;
    const preMap: Record<string, number> = { a: 1, alpha: 1, b: 2, beta: 2, c: 3, rc: 3, preview: 3 };
    const kind = m[3] ? preMap[m[3]] : undefined;
    return {
        epoch: m[1] ? Number(m[1]) : 0,
        release: m[2].split('.').map((n) => Number(n)),
        pre: kind ? [kind, m[4] ? Number(m[4]) : 0] : null,
        post: m[6] ? Number(m[6]) : null,
        dev: m[7] ? Number(m[7]) : null,
        semverPre: null,
    };
}

function compareParsed(a: Parsed, b: Parsed): number {
    if (a.epoch !== b.epoch) return a.epoch - b.epoch;
    const n = Math.max(a.release.length, b.release.length);
    for (let i = 0; i < n; i++) {
        const d = (a.release[i] ?? 0) - (b.release[i] ?? 0);
        if (d) return d;
    }
    if (a.semverPre || b.semverPre) return compareSemverPre(a.semverPre, b.semverPre);
    return comparePepTail(a, b);
}

function compareSemverPre(a: string[] | null, b: string[] | null): number {
    if (!a && !b) return 0;
    if (!a) return 1;
    if (!b) return -1;
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) {
        if (a[i] === undefined) return -1;
        if (b[i] === undefined) return 1;
        const an = /^\d+$/.test(a[i]!), bn = /^\d+$/.test(b[i]!);
        if (an && bn) {
            const d = Number(a[i]) - Number(b[i]);
            if (d) return d;
        } else if (an !== bn) return an ? -1 : 1;
        else if (a[i] !== b[i]) return a[i]! < b[i]! ? -1 : 1;
    }
    return 0;
}

function comparePepTail(a: Parsed, b: Parsed): number {
    const preA = pepPreKey(a);
    const preB = pepPreKey(b);
    if (preA !== preB) return preA - preB;
    const postA = a.post ?? Number.NEGATIVE_INFINITY;
    const postB = b.post ?? Number.NEGATIVE_INFINITY;
    if (postA !== postB) return postA - postB;
    const devA = a.dev ?? Number.POSITIVE_INFINITY;
    const devB = b.dev ?? Number.POSITIVE_INFINITY;
    if (devA !== devB) return devA - devB;
    return 0;
}

function pepPreKey(p: Parsed): number {
    if (p.pre) return p.pre[0] * 10_000 + p.pre[1];
    if (p.dev !== null && p.post === null) return Number.NEGATIVE_INFINITY;
    return Number.POSITIVE_INFINITY;
}

function samePackage(ecosystem: InstallEcosystem, left: string, right: string): boolean {
    if (ecosystem === 'npm') return left === right;
    return left.toLowerCase().replace(/[-_.]+/g, '-') === right.toLowerCase().replace(/[-_.]+/g, '-');
}
