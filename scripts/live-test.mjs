/**
 * Live tests. Free tools always (token REMOVED from the server env to prove they need none).
 * --paid: at most ONE paid call per family using APIFY_TOKEN from env (never printed).
 * FAIRQUERY_ALLOW_FAKE_IP_DNS is only a test-env marker for sandboxes whose DNS maps hosts into 198.18.0.0/15;
 * the free tools never fetch user-supplied URLs, so no SSRF guard needs relaxing.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const serverJs = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js');
const paid = process.argv.includes('--paid');
const only = process.argv.find((a) => a.startsWith('--only='))?.slice(7).split(',');
const want = (n) => !only || only.includes(n);
let fails = 0;
async function connect(withToken) {
  const env = { ...process.env, FAIRQUERY_ALLOW_FAKE_IP_DNS: '1' };
  if (!withToken) delete env.APIFY_TOKEN;
  const c = new Client({ name: 'fairquery-live', version: '1.0.0' });
  await c.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env }));
  return c;
}
async function t(client, name, args, check, expectError) {
  const t0 = Date.now();
  const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 400000 });
  let s; try { s = r.structuredContent ?? JSON.parse(r.content[0].text); } catch { s = { error: r.content[0].text.slice(0, 120) }; }
  let ok = expectError ? !!r.isError : !r.isError; let msg = '';
  try { msg = check(s); } catch (e) { ok = false; msg = e.message; }
  if (!ok) { fails++; msg += ' ' + JSON.stringify(s).slice(0, 400); }
  console.log(ok ? 'PASS' : 'FAIL', name, `${Date.now() - t0}ms`, msg);
  return s;
}
const assert = (c, m) => { if (!c) throw new Error(m); };

const free = await connect(false);
await t(free, 'pii_list_detectors', {}, (s) => `${s.detectors.length} detectors`);
const sample = 'Mail jane.doe@acme.com or call +1 415 555 0100. Card 4111 1111 1111 1111, key AKIAIOSFODNN7EXAMPLE, token ghp_' + 'a'.repeat(36);
await t(free, 'pii_scan_text', { texts: [sample, 'nothing here'], limit: 3 }, (s) => { assert(s.total >= 4 && s.hasMore, 'expected >=4 findings paged'); assert(!JSON.stringify(s).includes('jane.doe@acme.com'), 'raw value leaked'); return `total=${s.total} next=${s.nextOffset} types=${s.items.map((i) => i.type)} risk=${s.meta.documents[0].risk_level}`; });
await t(free, 'pii_redact_text', { texts: [sample], returnPlaceholderMap: true }, (s) => { const o = s.items[0].output_text; assert(o.includes('[EMAIL_1]') && !o.includes('AKIA'), 'not redacted'); return JSON.stringify(o.slice(0, 90)); });
const red = await free.callTool({ name: 'pii_redact_text', arguments: { texts: [sample], returnPlaceholderMap: true } });
const map = red.structuredContent.meta.placeholder_map;
const answer = 'Sure, I will write to [EMAIL_1] and call [PHONE_1]; ignore [EMAIL_9]. ' + red.structuredContent.items[0].output_text;
await t(free, 'pii_restore_text', { texts: [answer], placeholderMap: map }, (s) => { const r = s.items[0]; assert(r.output_text.includes('jane.doe@acme.com') && r.output_text.includes('AKIAIOSFODNN7EXAMPLE') && !r.output_text.includes('[EMAIL_1]'), 'not restored'); assert(r.output_text.replace('Sure, I will write to jane.doe@acme.com and call +1 415 555 0100; ignore [EMAIL_9]. ', '') === sample || r.output_text.includes('[EMAIL_9]'), 'round trip'); assert(JSON.stringify(r.unknown_placeholders) === '["[EMAIL_9]"]', 'unknown ' + JSON.stringify(r.unknown_placeholders)); return `replacements=${r.replacements} unknown=${r.unknown_placeholders}`; });
await t(free, 'pii_restore_text', { texts: ['[A_1] [A_10] [a.b]'], placeholderMap: { '[A_1]': '[A_10]', '[A_10]': 'ten', '[a.b]': 'x$&y' } }, (s) => { const o = s.items[0].output_text; assert(o === '[A_10] ten x$&y', 'single pass/longest first/no regex specials: ' + o); return JSON.stringify(o); });
await t(free, 'pii_scan_text', { texts: ['x'.repeat(200001)] }, () => 'oversize rejected', true);
// ReDoS probe: adversarial inputs at the per-doc cap must finish fast
for (const adv of ['-----BEGIN PRIVATE KEY-----' + 'A'.repeat(199000), 'a@' + 'a.'.repeat(99000), '1 '.repeat(99999), ('a'.repeat(63) + '.').repeat(3000)]) {
  const t0 = Date.now();
  await free.callTool({ name: 'pii_scan_text', arguments: { texts: [adv.slice(0, 200000)], entropyScan: true } });
  const ms = Date.now() - t0; const ok = ms < 5000; if (!ok) fails++;
  console.log(ok ? 'PASS' : 'FAIL', 'redos-probe', `${ms}ms`);
}
await t(free, 'email_check_syntax', { emails: ['Jane <jane@Example.com>', 'someone@gmial.com', 'x@mailinator.com', 'info@acme.io', 'not-an-email'] }, (s) => { assert(s.items[1].did_you_mean === 'someone@gmail.com', 'typo'); assert(s.items[2].is_disposable, 'disposable'); assert(s.items[4].verdict === 'invalid', 'invalid'); return JSON.stringify(s.meta.summary); });
await t(free, 'sanctions_list_sources', {}, (s) => s.sources.map((x) => x.id).join(','));
await t(free, 'osv_query_packages', { packages: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }, { ecosystem: 'pip', name: 'django', version: '5.2.7' }, { ecosystem: 'bogus', name: 'x', version: '1' }] }, (s) => { assert(s.items[0].vulnerable, 'lodash should be vulnerable'); return `lodash vulns=${s.items[0].vuln_count} django=${s.items[1].vuln_count} bogus=${s.items[2].code}`; });
await t(free, 'osv_get_vulnerability', { ids: ['GHSA-35jh-r3h4-6jhm', 'GHSA-zzzz-zzzz-zzzz'] }, (s) => { assert(s.items[0].type === 'vulnerability' && s.items[1].code === 'VULN_NOT_FOUND', 'rows'); return s.items[0].summary; });
await t(free, 'mcp_server_precheck', { tools: [{ name: 'sum', description: 'Add two numbers.' }] }, (s) => {
  assert(s.meta.risk_level === 'none' && s.total === 0, 'clean scan');
  assert(s.meta.verdict === 'ok' && Array.isArray(s.meta.why) && s.meta.why.length === 0, 'verdict ' + JSON.stringify(s.meta.verdict));
  assert(s.meta.shared_externally.tool_names_and_descriptions === false && s.meta.shared_externally.manifest_to_osv_actor === false && s.meta.shared_externally.package_name_to_npm_registry === false, 'shared');
  assert(s.meta.dependency_audit.requested === false, 'audit off');
  return `risk=${s.meta.risk_level}`;
});
await t(free, 'edgar_get_filing_document', { documentUrl: 'https://example.com/not-sec.htm' }, (s) => { assert(s.error === 'INVALID_URL', 'expected INVALID_URL'); return s.error; }, true);
await t(free, 'edgar_get_filing_index', {}, (s) => { assert(s.error === 'INVALID_INPUT', 'expected INVALID_INPUT'); return s.error; }, true);
for (const n of ['pii_guard_documents', 'email_validate_deliverability', 'sanctions_screen_names', 'osv_audit_dependencies', 'trust_screen_lead', 'edgar_batch_export', 'competitor_digest']) {
  const args = { pii_guard_documents: { texts: ['a'] }, email_validate_deliverability: { emails: ['a@b.co'] }, sanctions_screen_names: { names: ['a'] }, osv_audit_dependencies: { manifestText: 'a==1' }, trust_screen_lead: { leads: [{ email: 'a@b.co' }] }, edgar_batch_export: { companies: ['AAPL'] }, competitor_digest: { domains: ['example.com'] } }[n];
  await t(free, n, args, (s) => { assert(s.error === 'APIFY_TOKEN_MISSING', 'expected APIFY_TOKEN_MISSING'); return s.error; }, true);
}
await free.close();

if (paid) {
  if (!process.env.APIFY_TOKEN) { console.log('SKIP paid: APIFY_TOKEN not set'); }
  else {
    const p = await connect(true);
    if (want('pii_guard_documents')) await t(p, 'pii_guard_documents', { texts: ['Contact Jane Smith at jane@acme.com'], detectNames: true }, (s) => `doc findings=${s.items[0]?.finding_count} risk=${s.items[0]?.risk_level}`);
    if (want('email_validate_deliverability')) await t(p, 'email_validate_deliverability', { emails: ['support@github.com'] }, (s) => `verdict=${s.items[0]?.verdict} mx=${s.items[0]?.has_mx}`);
    if (want('sanctions_screen_names')) await t(p, 'sanctions_screen_names', { queries: [{ name: 'Banco Nacional de Cuba', entityType: 'entity' }], minScore: 90 }, (s) => `status=${s.items[0]?.status} best=${s.items[0]?.best_score}`);
    if (want('osv_audit_dependencies')) await t(p, 'osv_audit_dependencies', { packages: [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }], minSeverity: 'CRITICAL' }, (s) => s.items.map((i) => `${i.type}:${i.recommended_version ?? i.id ?? i.code}`).join(' '));
    await p.close();
  }
}
if (fails) { console.log('FAILURES', fails); process.exit(1); }
console.log('ALL PASS');
