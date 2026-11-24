/**
 * competitor_digest input shaping. The Actor is not started.
 * No APIFY_TOKEN. Never prints a token.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
    buildCompetitorDigestInput, competitorTargetError, resolveWatchlist, selectDigestRows,
} from '../dist/lib/competitor-digest.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const serverJs = path.join(root, 'dist', 'index.js');
let fails = 0;
const fail = (m) => { fails++; console.error('FAIL', m); };
const assert = (c, m) => { if (!c) fail(m); };

const def = resolveWatchlist(undefined);
assert(def.ok && def.name === 'default' && def.store === 'fairquery-competitor-tracker', 'default watchlist ' + JSON.stringify(def));
const named = resolveWatchlist('saas-competitors');
assert(named.ok && named.name === 'saas-competitors' && named.store === 'fairquery-competitor-tracker-saas-competitors', 'named ' + JSON.stringify(named));
const bang = resolveWatchlist('!!!');
assert(!bang.ok, 'bang watchlist should fail ' + JSON.stringify(bang));

const input = buildCompetitorDigestInput(
    { domains: ['linear.app'], digestJobs: true, digestTech: false },
    { name: named.name, store: named.store },
);
assert(input.mode === 'digest' && input.watchlistName === 'saas-competitors' && input.stateStoreName === named.store, 'input ' + JSON.stringify(input));
const dumped = JSON.stringify(input);
assert(!dumped.includes('getfairquery.com') && !dumped.includes('user@example.com'), 'input addressed a Fairquery host ' + dumped);

const rows = selectDigestRows([
    { type: 'digest', domain: 'linear.app', since: '2026-10-01', changed: false, changes_count: 0, is_baseline: true },
    { type: 'change', url: 'https://linear.app/pricing' },
    { type: 'error', domain: 'down.example' },
    { change_kind: 'digest', domain: 'cal.com' },
]);
assert(rows.length === 3 && rows[0].since === '2026-10-01' && rows[1].type === 'error' && rows[2].change_kind === 'digest', 'digest rows ' + JSON.stringify(rows));
assert(!rows.some((r) => r.type === 'change'), 'change row kept');

assert(competitorTargetError({ domains: ['localhost'] })?.includes('localhost'), 'localhost');
assert(competitorTargetError({ urls: ['http://linear.app/pricing'] })?.includes('https'), 'http url');
assert(competitorTargetError({ urls: ['https://10.1.2.3/pricing'] })?.includes('10.1.2.3'), 'private ip');
assert(competitorTargetError({ domains: ['printer.local'] }), 'dot local');
assert(competitorTargetError({ domains: ['example.com'] }) === null, 'example.com rejected');

const env = { ...process.env };
delete env.APIFY_TOKEN;
const client = new Client({ name: 'fairquery-competitor-digest', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env, stderr: 'pipe' }));
const missing = await client.callTool({ name: 'competitor_digest', arguments: { domains: ['example.com'] } });
const text = missing.content[0].text;
assert(missing.isError && text.includes('APIFY_TOKEN_MISSING'), 'missing token ' + text.slice(0, 240));
assert(!text.includes('user@example.com') && !text.includes('APIFY_TOKEN='), 'token or mail leaked');
const badWatch = await client.callTool({ name: 'competitor_digest', arguments: { watchlist: '!!!', domains: ['example.com'] } });
assert(badWatch.isError && badWatch.content[0].text.includes('INVALID_INPUT'), 'bad watchlist ' + badWatch.content[0].text.slice(0, 200));
await client.close();

if (fails) { console.error('COMPETITOR DIGEST FAILURES', fails); process.exit(1); }
console.log('COMPETITOR DIGEST PASS');
