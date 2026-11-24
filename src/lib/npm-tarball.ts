/**
 * Read manifest.json, server.json and package.json from a public npm registry tarball.
 * The bytes are parsed in memory. Nothing is written to disk, installed, or executed.
 * Lifecycle scripts are dropped before the JSON is handed to the scanner.
 */
import zlib from 'node:zlib';
import { HttpError, NPM_REGISTRY_HOSTS, registryGetBytes, registryGetJson } from '../common.js';
import { npmRegistryUrl, publishFactsFromPackument, type PublishFacts } from './mcp-precheck.js';
import { redactEmails, stripMaintainerPii } from './registry-privacy.js';

export const MAX_TARBALL_GZIP = 8_000_000;
export const MAX_TARBALL_UNPACKED = 20_000_000;
const MAX_MEMBER = 1_000_000;

const WANTED: Record<string, string> = {
    'package/package.json': 'package.json',
    'package/manifest.json': 'manifest.json',
    'package/server.json': 'server.json',
};

export interface RegistryFile {
    filename: string;
    text: string;
}

export interface PublishedPackage {
    ok: true;
    version: string;
    files: RegistryFile[];
    facts: PublishFacts;
}

export interface PublishedPackageError {
    ok: false;
    code: string;
    message: string;
    retryable: boolean;
}

export type LoadPublishedResult = PublishedPackage | PublishedPackageError;

export interface NpmFetchers {
    json: (url: string) => Promise<unknown>;
    bytes: (url: string) => Promise<Buffer>;
}

const defaultFetchers: NpmFetchers = {
    json: (url) => registryGetJson(url, NPM_REGISTRY_HOSTS),
    bytes: (url) => registryGetBytes(url, MAX_TARBALL_GZIP),
};

export function assertNpmTarballUrl(raw: string): URL {
    let u: URL;
    try {
        u = new URL(raw);
    } catch {
        throw Object.assign(new Error('npm tarball URL is not a URL.'), { code: 'TARBALL_HOST_NOT_ALLOWED' });
    }
    if (u.protocol !== 'https:' || u.username || u.password || (u.port !== '' && u.port !== '443') || u.hostname !== 'registry.npmjs.org') {
        throw Object.assign(new Error(`Refusing tarball host ${u.hostname || raw}.`), { code: 'TARBALL_HOST_NOT_ALLOWED' });
    }
    if (!u.pathname.includes('/-/') || !u.pathname.endsWith('.tgz')) {
        throw Object.assign(new Error('npm tarball URL is not a registry.npmjs.org /-/ *.tgz path.'), { code: 'TARBALL_HOST_NOT_ALLOWED' });
    }
    return u;
}

/** Gzip-unpack with a hard cap, then keep only the three manifest files. Other members are skipped. */
export function extractNpmPackageFiles(tgz: Buffer): RegistryFile[] {
    if (tgz.length > MAX_TARBALL_GZIP) {
        throw Object.assign(new Error(`Tarball is ${tgz.length} bytes (limit ${MAX_TARBALL_GZIP}).`), { code: 'TARBALL_TOO_LARGE' });
    }
    let raw: Buffer;
    try {
        raw = zlib.gunzipSync(tgz, { maxOutputLength: MAX_TARBALL_UNPACKED });
    } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (/too large|maxOutputLength|ERR_BUFFER/i.test(msg)) {
            throw Object.assign(new Error(`Tarball unpacks past ${MAX_TARBALL_UNPACKED} bytes.`), { code: 'TARBALL_TOO_LARGE' });
        }
        throw Object.assign(new Error('Tarball is not a gzip archive.'), { code: 'TARBALL_INVALID' });
    }
    if (raw.length > MAX_TARBALL_UNPACKED) {
        throw Object.assign(new Error(`Tarball unpacks to ${raw.length} bytes.`), { code: 'TARBALL_TOO_LARGE' });
    }
    const found = new Map<string, string>();
    let off = 0;
    while (off + 512 <= raw.length) {
        const header = raw.subarray(off, off + 512);
        if (header.every((b) => b === 0)) break;
        if (!tarChecksumOk(header)) {
            throw Object.assign(new Error('Tarball header checksum did not match.'), { code: 'TARBALL_INVALID' });
        }
        const name = tarName(header);
        const size = tarSize(header);
        const typeflag = header[156] ?? 0;
        if (!Number.isFinite(size) || size < 0 || off + 512 + size > raw.length) {
            throw Object.assign(new Error('Tarball member length is invalid.'), { code: 'TARBALL_INVALID' });
        }
        const dataStart = off + 512;
        off = dataStart + Math.ceil(size / 512) * 512;
        const filename = WANTED[name];
        const isFile = typeflag === 0 || typeflag === 48; // '\0' or '0'
        if (!filename || !isFile) continue;
        if (size > MAX_MEMBER) {
            throw Object.assign(new Error(`${filename} is ${size} bytes (limit ${MAX_MEMBER}).`), { code: 'TARBALL_TOO_LARGE' });
        }
        found.set(filename, raw.subarray(dataStart, dataStart + size).toString('utf8').replace(/^\uFEFF/, ''));
    }
    const files: RegistryFile[] = [];
    for (const filename of ['package.json', 'manifest.json', 'server.json']) {
        const text = found.get(filename);
        if (text === undefined) continue;
        files.push({ filename, text: sanitizeManifestText(filename, text) });
    }
    return files;
}

/** Drop maintainer identity and lifecycle scripts. The returned text is JSON, never evaluated. */
export function sanitizeManifestText(filename: string, text: string): string {
    let data: unknown;
    try {
        data = JSON.parse(text);
    } catch {
        return text;
    }
    const cleaned = stripMaintainerPii(data);
    if (filename === 'package.json' && cleaned && typeof cleaned === 'object' && !Array.isArray(cleaned)) {
        delete (cleaned as Record<string, unknown>).scripts;
    }
    return JSON.stringify(cleaned);
}

/**
 * Packument, then the tarball, one after the other. Uses dist-tags.latest.
 * Does not run preinstall, install, or postinstall.
 */
export async function loadPublishedNpmPackage(name: string, fetchers: NpmFetchers = defaultFetchers, now = Date.now()): Promise<LoadPublishedResult> {
    let doc: unknown;
    try {
        doc = await fetchers.json(npmRegistryUrl(name));
    } catch (e) {
        return registryError(e, name);
    }
    if (!doc || typeof doc !== 'object') {
        return { ok: false, code: 'REGISTRY_FETCH_FAILED', message: 'npm registry returned an unexpected document. The package was not assessed and this is not an ok verdict.', retryable: true };
    }
    const tags = (doc as { 'dist-tags'?: { latest?: unknown } })['dist-tags'];
    const version = typeof tags?.latest === 'string' ? tags.latest : '';
    if (!version) {
        return { ok: false, code: 'REGISTRY_NO_LATEST', message: `npm has no latest version for ${name.slice(0, 80)}. The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    const versions = (doc as { versions?: Record<string, { dist?: { tarball?: unknown } }> }).versions;
    const tarball = versions?.[version]?.dist?.tarball;
    if (typeof tarball !== 'string') {
        return { ok: false, code: 'TARBALL_INVALID', message: `npm did not publish a tarball URL for ${name.slice(0, 80)}@${version}. The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    let tarballUrl: URL;
    try {
        tarballUrl = assertNpmTarballUrl(tarball);
    } catch (e) {
        const err = e as { code?: string; message?: string };
        return { ok: false, code: err.code ?? 'TARBALL_HOST_NOT_ALLOWED', message: `${err.message ?? 'Tarball host refused.'} The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    let bytes: Buffer;
    try {
        bytes = await fetchers.bytes(tarballUrl.toString());
    } catch (e) {
        return registryError(e, name);
    }
    let files: RegistryFile[];
    try {
        files = extractNpmPackageFiles(bytes);
    } catch (e) {
        const err = e as { code?: string; message?: string };
        return { ok: false, code: err.code ?? 'TARBALL_INVALID', message: `${err.message ?? 'Could not read the tarball.'} The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    if (!files.some((f) => f.filename === 'package.json')) {
        return { ok: false, code: 'TARBALL_INVALID', message: `The npm tarball for ${name.slice(0, 80)}@${version} has no package.json. The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    const facts = publishFactsFromPackument(doc, version, now);
    if (facts.license) facts.license = redactEmails(facts.license);
    return { ok: true, version, files, facts };
}

function registryError(e: unknown, name: string): PublishedPackageError {
    if (e instanceof HttpError && e.status === 404) {
        return { ok: false, code: 'REGISTRY_NOT_FOUND', message: `npm has no package ${name.slice(0, 80)}. The package was not assessed and this is not an ok verdict.`, retryable: false };
    }
    const retryable = e instanceof HttpError ? e.status === 429 || e.status >= 500 : true;
    const message = e instanceof Error ? e.message : String(e);
    return { ok: false, code: 'REGISTRY_FETCH_FAILED', message: `${message} The package was not assessed and this is not an ok verdict.`, retryable };
}

function tarName(header: Buffer): string {
    const name = cString(header, 0, 100);
    const magic = header.subarray(257, 262).toString('utf8');
    const prefix = magic === 'ustar' ? cString(header, 345, 155) : '';
    if (prefix && name) return `${prefix}/${name}`;
    return prefix || name;
}

function tarSize(header: Buffer): number {
    const raw = cString(header, 124, 12).trim();
    if (!raw) return 0;
    const n = parseInt(raw, 8);
    return Number.isFinite(n) ? n : Number.NaN;
}

function tarChecksumOk(header: Buffer): boolean {
    const stored = parseInt(cString(header, 148, 8).trim(), 8);
    if (!Number.isFinite(stored)) return false;
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : header[i]!;
    return sum === stored;
}

function cString(buf: Buffer, start: number, len: number): string {
    const slice = buf.subarray(start, start + len);
    const nul = slice.indexOf(0);
    return slice.subarray(0, nul === -1 ? slice.length : nul).toString('utf8');
}
