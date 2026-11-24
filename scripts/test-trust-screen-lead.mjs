/**
 * trust_screen_lead go/no-go mapping. No Apify call and no token.
 * The verdict function is what the tool uses for every lead row.
 * Run after `npm run build` (smoke does, via dist/).
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { leadScreenVerdict } from '../dist/server.js';

const DISCLAIMER = 'Not a certified screening service. Automated fuzzy matching against public lists; false positives and misses are possible. Review every potential match manually and consult official sources/legal counsel before acting.';
const failures = [];
const check = (cond, msg) => { if (!cond) failures.push(msg); };

/** @type {{ email: string, sanctions: string, decision: string, go_nogo: string, reasons: string[] }[]} */
const cases = [
    { email: 'valid', sanctions: 'no_match', decision: 'pass', go_nogo: 'go', reasons: [] },
    { email: 'not_checked', sanctions: 'no_match', decision: 'pass', go_nogo: 'go', reasons: [] },
    { email: 'valid', sanctions: 'not_checked', decision: 'pass', go_nogo: 'go', reasons: [] },
    { email: 'not_checked', sanctions: 'not_checked', decision: 'pass', go_nogo: 'go', reasons: [] },
    { email: 'risky', sanctions: 'no_match', decision: 'review', go_nogo: 'no_go', reasons: ['EMAIL_RISKY'] },
    { email: 'invalid', sanctions: 'no_match', decision: 'block', go_nogo: 'no_go', reasons: ['EMAIL_INVALID'] },
    { email: 'valid', sanctions: 'potential_match', decision: 'block', go_nogo: 'no_go', reasons: ['SANCTIONS_POTENTIAL_MATCH'] },
    { email: 'invalid', sanctions: 'potential_match', decision: 'block', go_nogo: 'no_go', reasons: ['SANCTIONS_POTENTIAL_MATCH', 'EMAIL_INVALID'] },
    { email: 'risky', sanctions: 'potential_match', decision: 'block', go_nogo: 'no_go', reasons: ['SANCTIONS_POTENTIAL_MATCH', 'EMAIL_RISKY'] },
    { email: 'unavailable', sanctions: 'no_match', decision: 'review', go_nogo: 'no_go', reasons: ['CHECK_INCOMPLETE'] },
    { email: 'valid', sanctions: 'unavailable', decision: 'review', go_nogo: 'no_go', reasons: ['CHECK_INCOMPLETE'] },
    { email: 'unknown', sanctions: 'no_match', decision: 'review', go_nogo: 'no_go', reasons: ['CHECK_INCOMPLETE'] },
    { email: 'valid', sanctions: 'unknown', decision: 'review', go_nogo: 'no_go', reasons: ['CHECK_INCOMPLETE'] },
    { email: 'risky', sanctions: 'unavailable', decision: 'review', go_nogo: 'no_go', reasons: ['EMAIL_RISKY', 'CHECK_INCOMPLETE'] },
    { email: 'invalid', sanctions: 'unavailable', decision: 'block', go_nogo: 'no_go', reasons: ['EMAIL_INVALID', 'CHECK_INCOMPLETE'] },
];

for (const c of cases) {
    const got = leadScreenVerdict(c.email, c.sanctions);
    check(got.decision === c.decision && got.go_nogo === c.go_nogo && JSON.stringify(got.reasons) === JSON.stringify(c.reasons),
        `${c.email}/${c.sanctions} -> ${JSON.stringify(got)} expected decision ${c.decision} go_nogo ${c.go_nogo} reasons ${JSON.stringify(c.reasons)}`);
}
const passes = cases.filter((c) => c.decision === 'pass');
const held = cases.filter((c) => c.decision !== 'pass');
check(passes.every((c) => c.go_nogo === 'go') && held.every((c) => c.go_nogo === 'no_go'), 'go is pass-only; review and block are no_go');
console.log(`verdict cases: ${cases.length - failures.length}/${cases.length} matched`);

const serverJs = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js');
const env = { ...process.env };
delete env.APIFY_TOKEN;
const client = new Client({ name: 'fairquery-trust-screen-lead', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env }));
const info = client.getServerVersion();
check(info?.version === '1.1.13', `server version ${info?.version}`);
const { tools } = await client.listTools();
const tool = tools.find((t) => t.name === 'trust_screen_lead');
const desc = tool?.description ?? '';
const required = [
    'WHAT:', 'WHEN:', 'WHEN NOT:', 'RETURNS:', 'EXAMPLE:',
    'go_nogo',
    'go" only when decision is "pass"',
    '"review" and "block" are both "no_go"',
    'not legal clearance',
    'not permission to auto-onboard',
    'not permission to auto-deny without human review',
    'Not a certified KYC/AML service',
    'Potential matches need human review before acting',
    'Not for FCRA eligibility decisions',
    DISCLAIMER,
];
for (const phrase of required) if (!desc.includes(phrase)) failures.push('tool description missing: ' + phrase);
const overclaims = [
    'go is legal clearance',
    'cleared to onboard',
    'you may auto-onboard',
    'you may auto-deny',
    'permission to auto-deny the lead',
];
for (const phrase of overclaims) if (desc.toLowerCase().includes(phrase)) failures.push('tool description overclaims: ' + phrase);
const instr = client.getInstructions() ?? '';
check(instr.includes('go_nogo') && instr.includes('Not certified KYC/AML') && instr.includes('FCRA'), 'server instructions missing go/no-go limits');

async function errorCall(args) {
    const r = await client.callTool({ name: 'trust_screen_lead', arguments: args });
    const text = r.content?.[0]?.text ?? '';
    let body = {};
    try { body = JSON.parse(text); } catch { failures.push('error body was not JSON: ' + text.slice(0, 180)); }
    return { isError: r.isError, text, body, structured: r.structuredContent };
}
const disclaimerOn = (res) => res.body.disclaimer === DISCLAIMER && (res.structured == null || res.structured.disclaimer === DISCLAIMER);
const missing = await errorCall({ leads: [{ email: 'a@b.co', name: 'Example Co' }] });
check(missing.isError === true && missing.body.error === 'APIFY_TOKEN_MISSING', 'missing token error ' + missing.text.slice(0, 180));
check(disclaimerOn(missing), 'missing-token response disclaimer');
check(!missing.text.includes('APIFY_TOKEN=') && !/apify_api[_-]?/i.test(missing.text), 'token leaked into error text');
const empty = await errorCall({ leads: [{}] });
check(empty.isError === true && empty.body.error === 'INPUT_EMPTY', 'empty lead error ' + empty.text.slice(0, 180));
check(disclaimerOn(empty), 'empty-input response disclaimer');
await client.close();

if (failures.length) {
    console.log('FAIL');
    for (const f of failures) console.log(' - ' + f);
    process.exit(1);
}
console.log('PASS trust_screen_lead go_nogo mapping, tool copy, and disclaimer on error responses');
