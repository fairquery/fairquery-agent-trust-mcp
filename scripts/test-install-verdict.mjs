/**
 * osv_install_verdict with a fake registry and a fake OSV API.
 * No live network. No APIFY_TOKEN. Never prints a token.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { HttpError, registryGetJson } from '../dist/common.js';
import { assessInstallPackages } from '../dist/lib/install-verdict.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const serverJs = path.join(root, 'dist', 'index.js');
let fails = 0;
const fail = (m) => { fails++; console.error('FAIL', m); };
const assert = (c, m) => { if (!c) fail(m); };

const NOW = Date.parse('2026-10-26T00:00:00Z');
const DAY = 86_400_000;

function npmDoc(versions, extra = {}) {
    const versionDocs = {};
    for (const [version, meta] of Object.entries(versions)) versionDocs[version] = meta ?? {};
    const latest = extra.latest ?? Object.keys(versions).at(-1);
    return {
        name: extra.name ?? 'example',
        license: extra.license ?? 'MIT',
        'dist-tags': { latest },
        time: extra.time ?? Object.fromEntries(Object.keys(versions).map((v) => [v, '2020-01-01T00:00:00.000Z'])),
        versions: versionDocs,
    };
}

function ghsa(id, fixed, name = 'example', ecosystem = 'npm') {
    const events = [{ introduced: '0' }];
    if (fixed) events.push({ fixed });
    return {
        id,
        affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events }] }],
    };
}

function fakeNet(handler) {
    const calls = [];
    let active = 0;
    let maxActive = 0;
    const net = {
        calls,
        maxActive: () => maxActive,
        async getJson(url) {
            active += 1;
            maxActive = Math.max(maxActive, active);
            try {
                calls.push(['GET', url]);
                return await handler('GET', url, null);
            } finally {
                active -= 1;
            }
        },
        async postJson(url, body) {
            active += 1;
            maxActive = Math.max(maxActive, active);
            try {
                calls.push(['POST', url, body]);
                return await handler('POST', url, body);
            } finally {
                active -= 1;
            }
        },
    };
    return net;
}

async function run(packages, handler) {
    const net = fakeNet(handler);
    const rows = await assessInstallPackages(packages, { net, now: NOW });
    return { rows, net };
}

const clean = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.startsWith('https://registry.npmjs.org/')) return npmDoc({ '1.0.0': {}, '1.0.1': {} });
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(clean.rows[0].verdict === 'install' && clean.rows[0].malicious === false && clean.rows[0].pin_to === null, 'clean install ' + JSON.stringify(clean.rows[0]));
assert(clean.rows[0].fix_command === null && clean.rows[0].advisories.length === 0, 'clean extras');

const pinned = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url, body) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {}, '1.0.1': {}, '2.0.0': {} });
    if (method === 'GET' && url.includes('/vulns/')) return ghsa('GHSA-1111-2222-3333', '1.0.1');
    if (method === 'POST') {
        const version = body.queries[0].version;
        return { results: [{ vulns: version === '1.0.0' ? [{ id: 'GHSA-1111-2222-3333' }] : [] }] };
    }
    throw new Error('unexpected ' + url);
});
assert(pinned.rows[0].verdict === 'pin' && pinned.rows[0].pin_to === '1.0.1', 'pin lowest ' + JSON.stringify(pinned.rows[0]));
assert(pinned.rows[0].fix_command === 'npm i example@1.0.1', 'fix command ' + pinned.rows[0].fix_command);
assert(pinned.rows[0].malicious === false && pinned.rows[0].advisories.join(',') === 'GHSA-1111-2222-3333', 'pin advisories');
assert(pinned.net.calls.filter((c) => c[0] === 'POST').length === 2, 'querybatch then pin confirm ' + pinned.net.calls.filter((c) => c[0] === 'POST').length);

const mal = await run([{ ecosystem: 'npm', name: 'example', version: '1.2.3' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.2.3': {} }, { latest: '1.2.3' });
    if (method === 'GET' && url.includes('/vulns/')) throw new Error('MAL body must not be fetched');
    if (method === 'POST') return { results: [{ vulns: [{ id: 'MAL-2024-9999' }] }] };
    throw new Error('unexpected ' + url);
});
assert(mal.rows[0].verdict === 'block' && mal.rows[0].malicious === true && mal.rows[0].pin_to === null && mal.rows[0].fix_command === null, 'MAL block ' + JSON.stringify(mal.rows[0]));
assert(!mal.net.calls.some((c) => String(c[1]).includes('/vulns/')), 'MAL fetched a body');

const noFix = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {} }, { latest: '1.0.0' });
    if (method === 'GET' && url.includes('/vulns/')) return ghsa('GHSA-aaaa-bbbb-cccc', null);
    if (method === 'POST') return { results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] };
    throw new Error('unexpected ' + url);
});
assert(noFix.rows[0].verdict === 'block' && noFix.rows[0].malicious === false && noFix.rows[0].pin_to === null, 'no fix block ' + JSON.stringify(noFix.rows[0]));

const missing = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET') throw new HttpError(404, 'missing');
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(missing.rows[0].verdict === 'not_assessed' && missing.rows[0].verdict !== 'install', '404 not install ' + JSON.stringify(missing.rows[0]));

const unknownLatest = await run([{ ecosystem: 'npm', name: 'example' }], (method) => {
    if (method === 'GET') throw new HttpError(404, 'missing');
    return { results: [{ vulns: [] }] };
});
assert(unknownLatest.rows[0].verdict === 'not_assessed', '404 without version ' + unknownLatest.rows[0].verdict);
assert(unknownLatest.net.calls.some((c) => c[0] === 'POST' && c[2].queries[0].version === undefined), 'unversioned OSV query');

const malUnknown = await run([{ ecosystem: 'npm', name: 'example' }], (method) => {
    if (method === 'GET') throw new HttpError(404, 'missing');
    return { results: [{ vulns: [{ id: 'MAL-2024-0001' }] }] };
});
assert(malUnknown.rows[0].verdict === 'block' && malUnknown.rows[0].malicious === true, '404 plus MAL ' + JSON.stringify(malUnknown.rows[0]));

const osvDown = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {} });
    throw new Error('osv down');
});
assert(osvDown.rows[0].verdict === 'not_assessed' && osvDown.rows[0].malicious === null, 'osv down ' + JSON.stringify(osvDown.rows[0]));

const registryDown = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method) => {
    if (method === 'GET') throw new HttpError(503, 'busy');
    return { results: [{ vulns: [] }] };
});
assert(registryDown.rows[0].verdict === 'not_assessed' && registryDown.rows[0].verdict !== 'install', 'registry 503 ' + JSON.stringify(registryDown.rows[0]));

const deprecated = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) {
        return npmDoc({ '1.0.0': { deprecated: 'use other; mail hidden-maintainer@example.com' } }, { latest: '1.0.0' });
    }
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(deprecated.rows[0].verdict === 'install' && deprecated.rows[0].deprecated === true, 'deprecated still install ' + JSON.stringify(deprecated.rows[0]));
const depWhy = deprecated.rows[0].why.join(' ');
assert(depWhy.includes('deprecated') && depWhy.includes('[redacted-email]') && !depWhy.includes('hidden-maintainer@example.com'), 'deprecated why ' + depWhy);

const young = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) {
        return npmDoc({ '1.0.0': {} }, { latest: '1.0.0', time: { '1.0.0': new Date(NOW - 6 * DAY).toISOString() } });
    }
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(young.rows[0].verdict === 'install' && young.rows[0].published_days_ago === 6 && young.rows[0].why.join(' ').includes('under 7 days'), 'young ' + JSON.stringify(young.rows[0].why));

const weekOld = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) {
        return npmDoc({ '1.0.0': {} }, { latest: '1.0.0', time: { '1.0.0': new Date(NOW - 7 * DAY).toISOString() } });
    }
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(weekOld.rows[0].published_days_ago === 7 && !weekOld.rows[0].why.join(' ').includes('under 7'), 'exactly 7 days ' + JSON.stringify(weekOld.rows[0]));

const unknownVersion = await run([{ ecosystem: 'npm', name: 'example', version: '9.9.9' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {} }, { latest: '1.0.0' });
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(unknownVersion.rows[0].verdict === 'not_assessed', 'version missing ' + JSON.stringify(unknownVersion.rows[0]));

const latest = await run([{ ecosystem: 'npm', name: 'example' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {}, '2.0.0': {} }, { latest: '2.0.0' });
    if (method === 'POST') return { results: [{ vulns: [] }] };
    throw new Error('unexpected ' + url);
});
assert(latest.rows[0].verdict === 'install' && latest.rows[0].version === '2.0.0', 'omit version uses latest ' + JSON.stringify(latest.rows[0]));

const skipPre = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url, body) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {}, '1.0.1-beta.1': {}, '1.2.0': {} });
    if (method === 'GET' && url.includes('/vulns/')) return ghsa('GHSA-1111-2222-3333', '1.2.0');
    if (method === 'POST') {
        const version = body.queries[0].version;
        return { results: [{ vulns: version === '1.2.0' ? [] : [{ id: 'GHSA-1111-2222-3333' }] }] };
    }
    throw new Error('unexpected ' + url);
});
assert(skipPre.rows[0].verdict === 'pin' && skipPre.rows[0].pin_to === '1.2.0', 'skip prerelease ' + skipPre.rows[0].pin_to);

const mixed = await run([{ ecosystem: 'npm', name: 'example', version: '1.0.0' }], (method, url) => {
    if (method === 'GET' && url.includes('registry.npmjs.org')) return npmDoc({ '1.0.0': {}, '2.0.0': {} });
    if (method === 'GET' && url.endsWith('/GHSA-fix1-fix1-fix1')) return ghsa('GHSA-fix1-fix1-fix1', '2.0.0');
    if (method === 'GET' && url.endsWith('/GHSA-nofx-nofx-nofx')) return ghsa('GHSA-nofx-nofx-nofx', null);
    if (method === 'POST') return { results: [{ vulns: [{ id: 'GHSA-fix1-fix1-fix1' }, { id: 'GHSA-nofx-nofx-nofx' }] }] };
    throw new Error('unexpected ' + url);
});
assert(mixed.rows[0].verdict === 'block' && mixed.rows[0].malicious === false, 'mixed fix and no-fix ' + JSON.stringify(mixed.rows[0]));

const pypi = await run([{ ecosystem: 'PyPI', name: 'Django', version: '1.0.0' }], (method, url, body) => {
    if (method === 'GET' && url.startsWith('https://pypi.org/')) {
        return {
            info: {
                name: 'Django', version: '1.2.3', license: 'BSD-3-Clause',
                author_email: 'hidden-maintainer@example.com',
                vulnerabilities: [{ id: 'PYSEC-SHOULD-BE-IGNORED' }],
            },
            releases: {
                '1.0.0': [{ upload_time_iso_8601: '2020-01-01T00:00:00Z', yanked: false }],
                '1.2.3': [{ upload_time_iso_8601: '2024-01-01T00:00:00Z', yanked: false }],
            },
        };
    }
    if (method === 'GET' && url.includes('/vulns/')) return ghsa('GHSA-pypi-pypi-pypi', '1.2.3', 'Django', 'PyPI');
    if (method === 'POST') {
        const version = body.queries[0].version;
        assert(body.queries[0].package.ecosystem === 'PyPI' && body.queries[0].package.name === 'Django', 'pypi query ' + JSON.stringify(body.queries[0]));
        return { results: [{ vulns: version === '1.0.0' ? [{ id: 'GHSA-pypi-pypi-pypi' }] : [] }] };
    }
    throw new Error('unexpected ' + url);
});
assert(pypi.rows[0].verdict === 'pin' && pypi.rows[0].fix_command === 'pip install Django==1.2.3', 'pypi pin ' + JSON.stringify(pypi.rows[0]));
assert(!pypi.rows[0].advisories.includes('PYSEC-SHOULD-BE-IGNORED'), 'pypi vulnerabilities field used');
assert(!JSON.stringify(pypi.rows).includes('hidden-maintainer@example.com'), 'pypi author email leaked');

const badName = await run([{ ecosystem: 'npm', name: '../etc', version: '1.0.0' }], () => {
    throw new Error('registry must not be called');
});
assert(badName.rows[0].verdict === 'not_assessed' && badName.net.calls.length === 0, 'bad name ' + JSON.stringify(badName.rows[0]) + ' calls ' + badName.net.calls.length);

const pair = await run(
    [{ ecosystem: 'npm', name: 'one', version: '1.0.0' }, { ecosystem: 'npm', name: 'two', version: '1.0.0' }],
    async (method, url) => {
        if (method === 'GET' && url.includes('registry.npmjs.org')) {
            await new Promise((r) => setTimeout(r, 15));
            const name = url.split('/').pop();
            return npmDoc({ '1.0.0': {} }, { name, latest: '1.0.0' });
        }
        if (method === 'POST') return { results: [{ vulns: [] }, { vulns: [] }] };
        throw new Error('unexpected ' + url);
    },
);
assert(pair.rows.map((r) => r.verdict).join(',') === 'install,install', 'pair verdicts');
assert(pair.net.maxActive() === 1, 'registry calls overlapped ' + pair.net.maxActive());
assert(pair.net.calls.filter((c) => c[0] === 'GET').map((c) => c[1]).join(' ') === 'https://registry.npmjs.org/one https://registry.npmjs.org/two', 'serial order');

let ua = '';
await registryGetJson('https://registry.npmjs.org/left-pad', new Set(['registry.npmjs.org']), async (_url, init) => {
    ua = init.headers['User-Agent'];
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
});
assert(ua === 'Fairquery (info@getfairquery.com)', 'user agent ' + ua);

let hostRefused = false;
try {
    await registryGetJson('https://www.npmjs.com/package/left-pad', new Set(['registry.npmjs.org']), async () => {
        throw new Error('fetch should not run');
    });
} catch (e) {
    hostRefused = String(e.message || e).includes('HOST_NOT_ALLOWED');
}
assert(hostRefused, 'www.npmjs.com was allowed');

const env = { ...process.env };
delete env.APIFY_TOKEN;
const client = new Client({ name: 'fairquery-install-verdict', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env, stderr: 'pipe' }));
const listed = await client.listTools();
const tool = listed.tools.find((t) => t.name === 'osv_install_verdict');
assert(tool && tool.description.includes('Not a guarantee') && tool.description.includes('MAL-'), 'tool text ' + (tool?.description ?? '').slice(0, 180));
await client.close();

if (fails) { console.error('INSTALL VERDICT FAILURES', fails); process.exit(1); }
console.log('INSTALL VERDICT PASS');
