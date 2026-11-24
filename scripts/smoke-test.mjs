/** Smoke test: initialize + tools/list + one free call, with NO token in env. Never prints APIFY_TOKEN. */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const serverJs = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js');
const env = { ...process.env }; delete env.APIFY_TOKEN;
const client = new Client({ name: 'fairquery-smoke', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env }));
const { tools } = await client.listTools();
{
    const instr = client.getInstructions() ?? '';
    const missing = tools.map((t) => t.name).filter((n) => !instr.includes(n));
    if (missing.length) throw new Error('server instructions do not mention: ' + missing.join(', '));
    console.log('OK server instructions mention all', tools.length, 'tools');
}
const expected = ['pii_list_detectors', 'pii_scan_text', 'pii_redact_text', 'pii_restore_text', 'pii_guard_documents', 'email_check_syntax', 'email_validate_deliverability', 'sanctions_list_sources', 'sanctions_screen_names', 'osv_query_packages', 'osv_get_vulnerability', 'osv_audit_dependencies', 'osv_install_verdict', 'trust_screen_lead', 'mcp_server_precheck', 'competitor_digest', 'edgar_resolve_company', 'edgar_list_filings', 'edgar_get_filing_index', 'edgar_get_filing_document', 'edgar_get_company_facts', 'edgar_get_concept_across_companies', 'edgar_batch_export'];
const names = tools.map((t) => t.name);
const missing = expected.filter((n) => !names.includes(n));
for (const t of tools) for (const k of ['WHAT:', 'WHEN:', 'WHEN NOT:', 'COST:', 'BEHAVIOR:', 'PARAMETERS:', 'RETURNS:', 'EXAMPLE:']) if (!t.description.includes(k)) missing.push(`${t.name} lacks ${k}`);
const r = await client.callTool({ name: 'sanctions_screen_names', arguments: { names: ['x'] } });
const edgarBad = await client.callTool({ name: 'edgar_get_filing_document', arguments: { documentUrl: 'https://example.com/not-sec.htm' } });
if (!edgarBad.isError || !edgarBad.content[0].text.includes('INVALID_URL')) missing.push('edgar_get_filing_document off-host URL was not INVALID_URL');
const edgarMissing = await client.callTool({ name: 'edgar_get_filing_index', arguments: {} });
if (!edgarMissing.isError || !edgarMissing.content[0].text.includes('INVALID_INPUT')) missing.push('edgar_get_filing_index without a locator was not INVALID_INPUT');
const edgarPaid = await client.callTool({ name: 'edgar_batch_export', arguments: { companies: ['AAPL'] } });
if (!edgarPaid.isError || !edgarPaid.content[0].text.includes('APIFY_TOKEN_MISSING')) missing.push('edgar_batch_export without token was not APIFY_TOKEN_MISSING');
const pre = await client.callTool({ name: 'mcp_server_precheck', arguments: { tools: [{ name: 'sum', description: 'Add two numbers.' }] } });
const preBody = JSON.parse(pre.content[0].text);
if (pre.isError || preBody.meta?.verdict !== 'ok' || preBody.meta?.risk_level !== 'none') missing.push('clean precheck verdict ' + JSON.stringify(preBody.meta?.verdict));
const digest = await client.callTool({ name: 'competitor_digest', arguments: { domains: ['example.com'] } });
if (!digest.isError || !digest.content[0].text.includes('APIFY_TOKEN_MISSING')) missing.push('competitor_digest without token was not APIFY_TOKEN_MISSING');
const tokenErr = r.isError && r.content[0].text.includes('APIFY_TOKEN_MISSING');
const typos = ['someone@gmial.com', 'a@gmal.com', 'b@hotmial.com', 'c@yaho.com'];
const er = await client.callTool({ name: 'email_check_syntax', arguments: { emails: typos } });
const items = JSON.parse(er.content[0].text).items ?? [];
for (const it of items) if (it.is_disposable || !(it.reasons ?? []).includes('POSSIBLE_TYPO') || !it.did_you_mean) missing.push(`typo ${it.email ?? it.input}: ${JSON.stringify(it)}`);
if (items.length !== typos.length) missing.push('typo check returned ' + items.length + ' items');
console.log('typo-domain check: ' + items.map((i) => `${i.input ?? i.email}->${i.did_you_mean} disp=${i.is_disposable}`).join(', '));
await client.close();
console.log(`tools (${names.length}): ${names.join(', ')}`);
console.log(tokenErr ? 'PASS paid tool without token -> APIFY_TOKEN_MISSING' : 'FAIL token error');
if (missing.length || !tokenErr) { console.log('FAIL', missing); process.exit(1); }
console.log('SMOKE PASS');
