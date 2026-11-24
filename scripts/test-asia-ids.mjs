/**
 * Asia national-ID pack. Synthetic checksum examples only.
 * Positive cases find nothing on a build without the pack, so this file fails there and passes with it.
 * Run after `npm run build` (smoke does, via dist/).
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gstinCheckChar, isMyNumber, isVietnamCccd, verhoeff } from '../dist/lib/asia-ids.js';
import { DETECTORS, detect } from '../dist/lib/detectors.js';
import { Redactor, maskValue, restore } from '../dist/lib/redact.js';

const opt = {
    detectPii: true, detectSecrets: true, detectNames: false, detectAddresses: false,
    entropyScan: false, minEntropy: 3.5, defaultPhoneRegion: 'US', entityTypes: [], allowList: [],
};

const failures = [];
const check = (cond, msg) => { if (!cond) failures.push(msg); };

const RULES = [
    ['IN_AADHAAR', 'in-aadhaar-verhoeff'],
    ['IN_PAN', 'in-pan'],
    ['IN_GSTIN', 'in-gstin-mod36'],
    ['KR_RRN', 'kr-rrn-mod11'],
    ['JP_MY_NUMBER', 'jp-my-number'],
    ['SG_NRIC', 'sg-nric'],
    ['VN_CCCD', 'vn-cccd'],
    ['TW_NATIONAL_ID', 'tw-national-id'],
    ['CN_RESIDENT_ID', 'cn-resident-id-mod11-2'],
];
for (const [type, rule] of RULES) {
    const row = DETECTORS.find((d) => d.rule === rule);
    check(!!row && row.type === type && row.category === 'pii', `catalog missing ${type}/${rule}`);
}

// Wikipedia Verhoeff: the check digit of 236 is 3.
check(verhoeff('2363') === true, 'Verhoeff should accept 2363');
check(verhoeff('2369') === false, 'Verhoeff should reject 2369');
// Published GSTIN worked example (mod-36 check character V).
check(gstinCheckChar('27AAPFU0939F1Z') === 'V', 'GSTIN check character');

/** @type {{ text: string, type: string, value: string, confidence?: string }[]} */
const hits = [
    { text: 'Aadhaar 234123412346 on file', type: 'IN_AADHAAR', value: '234123412346' },
    { text: 'Aadhaar 2341 2341 2346 on file', type: 'IN_AADHAAR', value: '2341 2341 2346' },
    { text: 'Aadhaar 2341-2341-2346 on file', type: 'IN_AADHAAR', value: '2341-2341-2346' },
    { text: 'PAN AAAPZ1234C', type: 'IN_PAN', value: 'AAAPZ1234C' },
    { text: 'PAN aaapz1234c', type: 'IN_PAN', value: 'aaapz1234c' },
    { text: 'GSTIN 27AAPFU0939F1ZV', type: 'IN_GSTIN', value: '27AAPFU0939F1ZV' },
    { text: 'GSTIN 27aapfu0939f1zv', type: 'IN_GSTIN', value: '27aapfu0939f1zv' },
    { text: 'RRN 900101-1234568', type: 'KR_RRN', value: '900101-1234568' },
    { text: 'RRN 900101 1234568', type: 'KR_RRN', value: '900101 1234568' },
    { text: 'RRN 9001011234568', type: 'KR_RRN', value: '9001011234568' },
    { text: 'RRN 000229-3123454', type: 'KR_RRN', value: '000229-3123454' },
    { text: 'RRN 900101-5123450', type: 'KR_RRN', value: '900101-5123450' },
    { text: 'My Number 123456789018', type: 'JP_MY_NUMBER', value: '123456789018' },
    { text: 'My Number 1234 5678 9018', type: 'JP_MY_NUMBER', value: '1234 5678 9018' },
    { text: 'My Number 1234-5678-9018', type: 'JP_MY_NUMBER', value: '1234-5678-9018' },
    { text: 'NRIC S1234567D', type: 'SG_NRIC', value: 'S1234567D' },
    { text: 'NRIC s1234567d', type: 'SG_NRIC', value: 's1234567d' },
    { text: 'NRIC T1234567J', type: 'SG_NRIC', value: 'T1234567J' },
    { text: 'FIN F1234567N', type: 'SG_NRIC', value: 'F1234567N' },
    { text: 'FIN G1234567X', type: 'SG_NRIC', value: 'G1234567X' },
    { text: 'FIN M1234567K', type: 'SG_NRIC', value: 'M1234567K' },
    { text: 'FIN M9612050P', type: 'SG_NRIC', value: 'M9612050P' },
    { text: 'FIN M2200054X', type: 'SG_NRIC', value: 'M2200054X' },
    { text: 'CCCD 079203654321', type: 'VN_CCCD', value: '079203654321', confidence: 'medium' },
    { text: 'CCCD 079 203 654321', type: 'VN_CCCD', value: '079 203 654321', confidence: 'medium' },
    { text: 'CCCD 001203123456', type: 'VN_CCCD', value: '001203123456', confidence: 'medium' },
    { text: 'TWID A123456789', type: 'TW_NATIONAL_ID', value: 'A123456789' },
    { text: 'TWID a123456789', type: 'TW_NATIONAL_ID', value: 'a123456789' },
    { text: 'TWID AA00000009', type: 'TW_NATIONAL_ID', value: 'AA00000009' },
    { text: 'TWID A800000005', type: 'TW_NATIONAL_ID', value: 'A800000005' },
    { text: 'China 110101199003078152', type: 'CN_RESIDENT_ID', value: '110101199003078152' },
    { text: 'China 11010119900307002X', type: 'CN_RESIDENT_ID', value: '11010119900307002X' },
    { text: 'China 11010119900307002x', type: 'CN_RESIDENT_ID', value: '11010119900307002x' },
];

for (const hit of hits) {
    const found = await detect(hit.text, opt);
    const match = found.filter((f) => f.type === hit.type && f.value === hit.value);
    check(match.length === 1, `${hit.type} not found in ${JSON.stringify(hit.text)} -> ${found.map((f) => f.type + ':' + f.value).join(', ') || '(none)'}`);
    if (match[0] && hit.confidence) check(match[0].confidence === hit.confidence, `${hit.type} confidence ${match[0].confidence}`);
    check(found.length === 1, `${hit.type} extra findings in ${JSON.stringify(hit.text)}: ${found.map((f) => f.type).join(',')}`);
}

// Regex matches, checksum or structure does not.
const misses = [
    '234123412340',
    '111111111111',
    'AAAXX1234C',
    '27AAPFU0939F1ZW',
    '27AAAXX1234C1ZM',
    '900101-1234567',
    '900231-1234567',
    '000229-1123459',
    '123456789019',
    'S1234567E',
    'M1234567B',
    '099203654321',
    '079299123456',
    '079203000000',
    '079403123456',
    'A123456788',
    'AA00000008',
    '110101199003078153',
    '990101199003078156',
    '110101199002318150',
    '4111 1111 1111 1111',
    'SSN 123-45-6789',
];
// The card and the SSN are positive controls for the old detectors, checked below.
const rejected = misses.slice(0, -2);
for (const text of rejected) {
    const found = await detect(text, opt);
    const asia = found.filter((f) => RULES.some(([type]) => type === f.type));
    check(asia.length === 0, `false positive ${asia.map((f) => f.type + ':' + f.value).join(',')} in ${text}`);
}

const state40 = '40AAPFU0939F1Z' + gstinCheckChar('40AAPFU0939F1Z');
check((await detect(state40, opt)).length === 0, `state 40 GSTIN should not match (${state40})`);

const card = await detect('4111 1111 1111 1111', opt);
check(card.length === 1 && card[0].type === 'CREDIT_CARD', `card became ${card.map((f) => f.type).join(',')}`);
const ssn = await detect('SSN 123-45-6789', opt);
check(ssn.length === 1 && ssn[0].type === 'SSN', `ssn became ${ssn.map((f) => f.type).join(',')}`);

// Gansu IDs share UnionPay's 62 prefix. A Luhn-valid one stays a resident ID.
const gansu = await detect('620102199003070069', opt);
check(gansu.length === 1 && gansu[0].type === 'CN_RESIDENT_ID', `gansu luhn id became ${gansu.map((f) => f.type).join(',')}`);

// Same 12 digits, both checksums: Aadhaar wins. CCCD-shaped My Number stays My Number.
const both = await detect('200000000050', opt);
check(both.length === 1 && both[0].type === 'IN_AADHAAR', `dual checksum became ${both.map((f) => f.type).join(',')}`);
check(isMyNumber('079203000001') && !isVietnamCccd('079203000001'), 'CCCD validator should yield to My Number');
const cccdMy = await detect('079203000001', opt);
check(cccdMy.length === 1 && cccdMy[0].type === 'JP_MY_NUMBER', `cccd/my became ${cccdMy.map((f) => f.type).join(',')}`);

const paragraph = 'Aadhaar 2341 2341 2346. PAN aaapz1234c. GSTIN 27aapfu0939f1zv. RRN 900101-1234568. My Number 1234-5678-9018. NRIC s1234567d. CCCD 079 203 654321. TWID A123456789. China 110101199003078152.';
const all = await detect(paragraph, opt);
check(all.map((f) => f.type).join(',') === RULES.map(([type]) => type).join(','), `paragraph types ${all.map((f) => f.type).join(',')}`);
check(!all.some((f) => f.type === 'IN_PAN' && f.value.toUpperCase().includes('AAPFU')), 'PAN matched inside GSTIN');

const onlyPan = await detect(paragraph, { ...opt, entityTypes: ['in_pan'] });
check(onlyPan.length === 1 && onlyPan[0].type === 'IN_PAN', `entityTypes filter ${onlyPan.map((f) => f.type).join(',')}`);
const allowed = await detect(paragraph, { ...opt, allowList: ['2341 2341 2346', 'S1234567D'] });
check(!allowed.some((f) => f.type === 'IN_AADHAAR' || f.type === 'SG_NRIC'), 'allowList did not drop Aadhaar and NRIC');
check(allowed.length === 7, `allowList left ${allowed.length}`);

const masked = maskValue({ type: 'IN_AADHAAR', category: 'pii', value: '2341 2341 2346' });
check(masked === '**** **** 2346', `mask ${masked}`);
check(maskValue({ type: 'KR_RRN', category: 'pii', value: '900101-1234568' }) === '******-***4568', 'rrn mask');
check(maskValue({ type: 'CN_RESIDENT_ID', category: 'pii', value: '110101199003078152' }).endsWith('8152'), 'china mask');
check(!masked.includes('2341'), 'mask kept the front of the Aadhaar');

const red = new Redactor('placeholder', 'test-salt', true);
const redacted = red.apply(paragraph, all).text;
check(redacted.includes('[IN_AADHAAR_1]') && redacted.includes('[CN_RESIDENT_ID_1]'), `placeholders ${redacted}`);
check(!redacted.includes('2341') && !redacted.includes('110101'), 'placeholder redact left raw digits');
check(restore(redacted, red.map) === paragraph, 'restore round trip');
const maskedDoc = new Redactor('mask', 'test-salt', true).apply(paragraph, all).text;
check(!maskedDoc.includes('234123412346') && !maskedDoc.includes('27aapfu0939f1zv') && maskedDoc.includes('2346'), `mask style ${maskedDoc}`);

// Tool path: catalog, high risk, masked scan, redact, restore.
const serverJs = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js');
const env = { ...process.env };
delete env.APIFY_TOKEN;
const client = new Client({ name: 'fairquery-asia-ids', version: '1.0.0' });
await client.connect(new StdioClientTransport({ command: process.execPath, args: [serverJs], env }));
const { tools } = await client.listTools();
const scanTool = tools.find((t) => t.name === 'pii_scan_text');
check(!!scanTool && scanTool.description.includes('Aadhaar') && scanTool.description.includes('My Number'), 'pii_scan_text description omits the Asia pack');
const listed = await client.callTool({ name: 'pii_list_detectors', arguments: {} });
const catalog = listed.structuredContent.detectors;
for (const [type, rule] of RULES) {
    const row = catalog.find((d) => d.type === type && d.rule === rule);
    check(!!row && row.local === true && row.category === 'pii', `pii_list_detectors missing local ${type}`);
}
const scanned = await client.callTool({ name: 'pii_scan_text', arguments: { texts: [paragraph, '079203654321'], limit: 20 } });
const body = JSON.stringify(scanned.structuredContent);
check(scanned.structuredContent.meta.documents[0].risk_level === 'high', `paragraph risk ${scanned.structuredContent.meta.documents[0].risk_level}`);
check(scanned.structuredContent.meta.documents[1].risk_level === 'high', `cccd-only risk ${scanned.structuredContent.meta.documents[1].risk_level}`);
check(!body.includes('2341 2341 2346') && !body.includes('27aapfu0939f1zv') && !body.includes('110101199003078152'), 'scan leaked a raw national ID');
check(scanned.structuredContent.total === 10, `scan total ${scanned.structuredContent.total}`);
const redTool = await client.callTool({ name: 'pii_redact_text', arguments: { texts: [paragraph], returnPlaceholderMap: true, limit: 5 } });
const outText = redTool.structuredContent.items[0].output_text;
const map = redTool.structuredContent.meta.placeholder_map;
check(outText.includes('[VN_CCCD_1]') && !outText.includes('654321'), `tool redact ${outText}`);
const restored = await client.callTool({ name: 'pii_restore_text', arguments: { texts: [outText], placeholderMap: map } });
check(restored.structuredContent.items[0].output_text === paragraph, 'tool restore');
await client.close();

if (failures.length) {
    console.log('FAIL', failures.length);
    for (const f of failures) console.log(' -', f);
    process.exit(1);
}
console.log('ASIA ID PACK PASS', hits.length, 'vectors');
