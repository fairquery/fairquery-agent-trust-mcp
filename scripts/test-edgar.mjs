/**
 * SEC EDGAR tools. SEC is mocked with a fake fetch. Never prints APIFY_TOKEN or response bodies that could hold one.
 * Run after `npm run build` (imports dist/).
 */
import { htmlToText, resetSecStateForTests, safeFilingFileName, secJson, SEC_USER_AGENT } from '../dist/lib/sec.js';
import { parseFilingIndex } from '../dist/lib/filing-index.js';
import {
    edgarGetCompanyFacts,
    edgarGetConceptAcrossCompanies,
    edgarGetFilingDocument,
    edgarGetFilingIndex,
    edgarListFilings,
    edgarResolveCompany,
    filingRowsFromRecent,
    filterFilings,
    resolveCompanyQueries,
} from '../dist/lib/edgar.js';

const failures = [];
const check = (cond, msg) => { if (!cond) failures.push(msg); };
const textOf = (r) => JSON.parse(r.content[0].text);

const TICKERS = {
    0: { cik_str: 1045810, ticker: 'NVDA', title: 'NVIDIA CORP' },
    1: { cik_str: 320193, ticker: 'AAPL', title: 'Apple Inc.' },
    2: { cik_str: 1652044, ticker: 'GOOGL', title: 'Alphabet Inc.' },
    3: { cik_str: 1652044, ticker: 'GOOG', title: 'Alphabet Inc.' },
};
const SUBMISSIONS = {
    cik: '0000320193',
    name: 'Apple Inc.',
    tickers: ['AAPL'],
    filings: {
        recent: {
            accessionNumber: ['0000320193-24-000123', '0000320193-24-000081', '0000320193-23-000106'],
            form: ['10-K', '10-Q', '10-K/A'],
            filingDate: ['2024-11-01', '2024-08-02', '2023-11-03'],
            reportDate: ['2024-09-28', '2024-06-29', ''],
            primaryDocument: ['aapl-20240928.htm', '', 'aapl-20230930.htm'],
            primaryDocDescription: ['10-K', '10-Q', '10-K/A'],
            items: ['', '2.02', ''],
            size: [1000, 0, 800],
        },
        files: [{ name: 'CIK0000320193-submissions-001.json' }],
    },
};
const ARCHIVE = {
    accessionNumber: ['0000320193-20-000096'],
    form: ['10-K'],
    filingDate: ['2020-10-30'],
    reportDate: ['2020-09-26'],
    primaryDocument: ['aapl-20200926.htm'],
    primaryDocDescription: ['10-K'],
    items: [''],
    size: [500],
};
const INDEX_HTML = `<div id="formName"><strong>Form 10-K</strong> - Annual report: </div>
<div class="infoHead">Filing Date</div><div class="info">2024-11-01</div>
<div class="infoHead">Accepted</div><div class="info">2024-11-01 16:30:00</div>
<div class="infoHead">Period of Report</div><div class="info">2024-09-28</div>
<div class="infoHead">Documents</div><div class="info">3</div>
<div class="infoHead">Items</div><div class="info">2.02<br>9.01</div>
<span class="companyName">Apple Inc. (Filer) <acronym title="Central Index Key">CIK</acronym>: <a href="/cgi-bin/browse-edgar?CIK=0000320193">0000320193</a></span>
<table class="tableFile" summary="Document Format Files">
<tr><td>1</td><td>FORM 10-K</td><td><a href="/Archives/edgar/data/320193/000032019324000123/aapl-20240928.htm">aapl-20240928.htm</a></td><td>10-K</td><td>12345</td></tr>
<tr><td>2</td><td>EX-21.1</td><td><a href="/ix?doc=/Archives/edgar/data/320193/000032019324000123/ex21.htm">ex21.htm</a> <span>iXBRL</span></td><td>EX-21.1</td><td>999</td></tr>
</table>
<table class="tableFile" summary="Data Files">
<tr><td>3</td><td>XBRL SCHEMA</td><td><a href="/Archives/edgar/data/320193/000032019324000123/aapl.xsd">aapl.xsd</a></td><td>EX-101.SCH</td><td>100</td></tr>
</table>`;
const DOC_HTML = '<html><head><style>x{}</style></head><body><ix:header>SECRET</ix:header><p>Risk factors &amp; more &#65;</p><script>nope()</script></body></html>';
const FACTS = {
    cik: 320193,
    entityName: 'Apple Inc.',
    facts: {
        'us-gaap': {
            Revenues: {
                label: 'Revenues',
                units: {
                    USD: [
                        { val: 383285000000, start: '2022-10-01', end: '2023-09-30', fy: 2023, fp: 'FY', form: '10-K', filed: '2023-11-03', accn: '0000320193-23-000106' },
                        { val: 391035000000, start: '2023-10-01', end: '2024-09-28', fy: 2024, fp: 'FY', form: '10-K', filed: '2024-11-01', accn: '0000320193-24-000123' },
                        { val: 390000000000, start: '2023-10-01', end: '2024-09-28', fy: 2024, fp: 'FY', form: '10-K/A', filed: '2024-12-01', accn: '0000320193-24-000200' },
                    ],
                },
            },
            Assets: { label: 'Assets', units: { USD: [{ val: 100, end: '2024-09-28', fy: 2024, fp: 'FY', form: '10-K', filed: '2024-11-01' }] } },
        },
        dei: { EntityCommonStockSharesOutstanding: { label: 'Shares outstanding', units: { shares: [{ val: 15000000000, end: '2024-10-18', fp: 'FY', form: '10-K', filed: '2024-11-01' }] } } },
    },
};
const FRAME = {
    taxonomy: 'us-gaap', tag: 'Assets', ccp: 'CY2023Q4I', uom: 'USD', label: 'Assets', pts: 2,
    data: [
        { accn: '0000320193-23-000106', cik: 320193, entityName: 'Apple Inc.', end: '2023-12-31', val: 100, loc: 'US' },
        { accn: '0001045810-23-000001', cik: 1045810, entityName: 'NVIDIA CORP', end: '2023-12-31', val: 50 },
    ],
};
const INDEX_URL = 'https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/0000320193-24-000123-index.htm';
const DOC_URL = 'https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/aapl-20240928.htm';

const calls = [];
function jsonRes(body, status = 200, headers = {}) {
    return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
}
function installFetch() {
    globalThis.fetch = async (input, init) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        calls.push({
            url,
            ua: headers.get('user-agent'),
            redirect: init?.redirect,
            hasAuth: [...headers.keys()].some((k) => k.toLowerCase() === 'authorization'),
        });
        if (url.endsWith('/files/company_tickers.json')) return jsonRes(TICKERS);
        if (url === 'https://data.sec.gov/submissions/CIK0000320193.json') return jsonRes(SUBMISSIONS);
        if (url === 'https://data.sec.gov/submissions/CIK0000320193-submissions-001.json') return jsonRes(ARCHIVE);
        if (url === INDEX_URL) return new Response(INDEX_HTML, { status: 200, headers: { 'content-type': 'text/html' } });
        if (url === DOC_URL || url.endsWith('/ex21.htm')) return new Response(DOC_HTML, { status: 200, headers: { 'content-type': 'text/html' } });
        if (url.endsWith('/bare.htm')) return new Response(DOC_HTML, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
        if (url.includes('/companyfacts/')) return jsonRes(FACTS);
        if (url.includes('/frames/')) return jsonRes(FRAME);
        if (url.endsWith('/0000320193-24-000999-index.htm')) return new Response('<html></html>', { status: 200, headers: { 'content-type': 'text/html' } });
        return new Response('missing', { status: 404, headers: { 'content-type': 'text/plain' } });
    };
}

// ---- pure helpers, no network ----
const plain = htmlToText(DOC_HTML);
check(plain === 'Risk factors & more A', 'htmlToText: ' + JSON.stringify(plain));
check(!plain.includes('SECRET') && !plain.includes('nope'), 'htmlToText stripped header and script');

const parsed = parseFilingIndex(INDEX_HTML);
check(parsed.header.form === '10-K' && parsed.header.period_of_report === '2024-09-28', 'index header');
check(parsed.header.filers[0].name === 'Apple Inc.' && parsed.header.filers[0].cik === '0000320193' && parsed.header.filers[0].role === 'Filer', 'filer ' + JSON.stringify(parsed.header.filers));
check(JSON.stringify(parsed.header.items) === '["2.02","9.01"]', 'items ' + JSON.stringify(parsed.header.items));
check(parsed.documents.length === 3, '3 index files');
check(parsed.documents[1].inline_xbrl === true && parsed.documents[1].url === 'https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/ex21.htm', 'ix viewer prefix removed');
check(parsed.documents[2].section === 'data' && parsed.documents[2].doc_type === 'EX-101.SCH', 'data file');

const unsafe = filingRowsFromRecent('0000320193', {
    accessionNumber: ['0000320193-24-000123'],
    form: ['8-K'],
    filingDate: ['2024-11-01'],
    primaryDocument: ['../secret.htm'],
    reportDate: [''],
    items: [''],
    size: [0],
});
check(unsafe[0].document_url === null && unsafe[0].size_bytes === 0 && unsafe[0].report_date === null, 'unsafe primary name dropped, zero size kept');
check(safeFilingFileName('ex99-1.htm') === 'ex99-1.htm' && safeFilingFileName('../x') === undefined && safeFilingFileName('a/b.htm') === undefined, 'file name guard');

const onlyAnnual = filterFilings(
    [{ form: '10-K', filing_date: '2024-11-01' }, { form: '10-K/A', filing_date: '2024-12-01' }, { form: '10-Q', filing_date: '2024-08-02' }],
    ['10-K'],
    '2024-01-01',
    undefined,
);
check(onlyAnnual.length === 1 && onlyAnnual[0].form === '10-K', '10-K does not include 10-K/A');

const mapRows = Object.values(TICKERS);
const resolved = resolveCompanyQueries(mapRows, ['NVDA', 'nope'], 5);
check(resolved[0].match === 'ticker' && resolved[0].cik === '0001045810' && resolved[1].code === 'COMPANY_NOT_FOUND', 'resolve one hit and one miss');
check(resolveCompanyQueries(mapRows, ['1652044'], 1).length === 1, 'maxMatches caps multi-ticker CIK');

let threw = false;
try { await secJson('https://evil.example/company_tickers.json'); } catch (e) { threw = e.message.startsWith('HOST_NOT_ALLOWED'); }
check(threw, 'non-SEC host rejected before fetch');
threw = false;
try { await secJson('http://www.sec.gov/files/company_tickers.json'); } catch (e) { threw = e.message.startsWith('HOST_NOT_ALLOWED'); }
check(threw, 'http rejected');
threw = false;
try { await secJson('https://user:pass@www.sec.gov/files/company_tickers.json'); } catch (e) { threw = e.message.startsWith('HOST_NOT_ALLOWED'); }
check(threw, 'userinfo rejected');

// ---- mocked SEC ----
process.env.APIFY_TOKEN = 'unit-test-token-do-not-print';
installFetch();
resetSecStateForTests();

const resolvedLive = textOf(await edgarResolveCompany({ queries: ['NVDA', 'apple', '320193', '1652044', 'not-a-company'], maxMatchesPerQuery: 5 }));
check(resolvedLive.count === 6, 'resolve count ' + resolvedLive.count);
check(resolvedLive.items[0].ticker === 'NVDA' && resolvedLive.items[0].match === 'ticker', 'NVDA');
check(resolvedLive.items[1].ticker === 'AAPL' && resolvedLive.items[1].match === 'name', 'apple name');
check(resolvedLive.items[2].cik === '0000320193' && resolvedLive.items[2].match === 'cik', 'AAPL cik');
check(resolvedLive.items[3].ticker === 'GOOGL' && resolvedLive.items[4].ticker === 'GOOG', 'multi ticker CIK');
check(resolvedLive.items[5].code === 'COMPANY_NOT_FOUND', 'unknown name');
const tickerFetches = () => calls.filter((c) => c.url.endsWith('/files/company_tickers.json')).length;
check(tickerFetches() === 1, 'ticker map fetched once');
await edgarResolveCompany({ queries: ['AAPL'] });
check(tickerFetches() === 1, 'ticker map cached');

const filings = textOf(await edgarListFilings({ company: 'AAPL', formTypes: ['10-K'], since: '2020-01-01', limit: 1, offset: 0 }));
check(filings.total === 1 && filings.items[0].form === '10-K' && filings.items[0].document_url === DOC_URL, 'only the 10-K, not the amendment');
check(filings.hasMore === false && filings.meta.cik === '0000320193' && filings.meta.name === 'Apple Inc.', 'filings meta');
const page = textOf(await edgarListFilings({ company: 'AAPL', limit: 1, offset: 0 }));
check(page.total === 3 && page.hasMore === true && page.nextOffset === 1 && page.items[0].filing_date === '2024-11-01', 'newest first page');
const quarterly = textOf(await edgarListFilings({ company: 'AAPL', formTypes: ['10-Q'], limit: 5 }));
check(quarterly.items[0].document_url === null && quarterly.items[0].size_bytes === 0 && quarterly.items[0].items === '2.02', 'empty primary doc and zero size');
const older = textOf(await edgarListFilings({ company: 'AAPL', formTypes: ['10-K'], since: '2020-01-01', includeOlder: true, limit: 10 }));
check(older.total === 2 && older.items.some((r) => r.filing_date === '2020-10-30'), 'includeOlder loads the archive');
check(!calls.some((c) => c.url.includes('evil.example')), 'no off-host fetch');

const badArchive = SUBMISSIONS.filings.files;
SUBMISSIONS.filings.files = [{ name: 'https://evil.example/x.json' }];
const badArch = await edgarListFilings({ company: 'AAPL', includeOlder: true });
check(badArch.isError && textOf(badArch).error === 'SEC_FETCH_FAILED' && textOf(badArch).retryable === false, 'bad archive name ' + textOf(badArch).error);
check(!calls.some((c) => c.url.includes('evil.example')), 'bad archive name was not fetched');
SUBMISSIONS.filings.files = badArchive;

const index = textOf(await edgarGetFilingIndex({ company: 'AAPL', accessionNumber: '000032019324000123', docTypes: ['EX-21.1'] }));
check(index.total === 1 && index.items[0].doc_type === 'EX-21.1' && index.meta.form === '10-K' && index.meta.index_url === INDEX_URL, 'exhibit filter');
const badIndex = await edgarGetFilingIndex({ indexUrl: 'https://www.sec.gov/Archives/edgar/data/320193/not-an-index' });
check(badIndex.isError && textOf(badIndex).error === 'INVALID_URL', 'bad index url');
const missingIndex = await edgarGetFilingIndex({});
check(missingIndex.isError && textOf(missingIndex).error === 'INVALID_INPUT', 'index requires url or company');
const emptyIndex = await edgarGetFilingIndex({ indexUrl: 'https://www.sec.gov/Archives/edgar/data/320193/000032019324000999/0000320193-24-000999-index.htm' });
check(emptyIndex.isError && textOf(emptyIndex).error === 'NOT_FOUND', 'empty index');

const doc = textOf(await edgarGetFilingDocument({ documentUrl: DOC_URL, maxChars: 500 }));
check(doc.text === 'Risk factors & more A' && doc.hasMore === false && doc.document_url === DOC_URL, 'document text');
const pagedDoc = textOf(await edgarGetFilingDocument({ documentUrl: DOC_URL, maxChars: 500, offset: 0 }));
check(pagedDoc.returned_chars === pagedDoc.text.length, 'returned_chars');
const raw = textOf(await edgarGetFilingDocument({ documentUrl: DOC_URL, raw: true, maxChars: 500 }));
check(raw.text.includes('<script>') && raw.text.includes('SECRET'), 'raw keeps html');
const bare = textOf(await edgarGetFilingDocument({ documentUrl: 'https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/bare.htm', maxChars: 500 }));
check(bare.text === 'Risk factors & more A', '.htm without html content-type is still converted');
const byAcc = textOf(await edgarGetFilingDocument({ company: 'AAPL', accessionNumber: '0000320193-24-000123', maxChars: 500 }));
check(byAcc.document_url === DOC_URL && byAcc.text.startsWith('Risk factors'), 'primary document by accession');
const named = textOf(await edgarGetFilingDocument({ company: 'AAPL', accessionNumber: '0000320193-24-000123', document: 'ex21.htm', maxChars: 500 }));
check(named.document_url.endsWith('/ex21.htm'), 'named exhibit');
const pathDoc = await edgarGetFilingDocument({ company: 'AAPL', accessionNumber: '0000320193-24-000123', document: '../secret.htm' });
check(pathDoc.isError && textOf(pathDoc).error === 'INVALID_INPUT', 'document path rejected');
const offHost = await edgarGetFilingDocument({ documentUrl: 'https://example.com/a.htm' });
check(offHost.isError && textOf(offHost).error === 'INVALID_URL', 'off-host document url');
const noArgs = await edgarGetFilingDocument({});
check(noArgs.isError && textOf(noArgs).error === 'INVALID_INPUT', 'document requires a locator');
const missingFiling = await edgarGetFilingDocument({ company: 'AAPL', accessionNumber: '0000320193-99-000001' });
check(missingFiling.isError && textOf(missingFiling).error === 'FILING_NOT_FOUND', 'unknown accession');
const callsBeforeOffHostRepeat = calls.length;
await edgarGetFilingDocument({ documentUrl: 'https://example.com/a.htm' });
check(calls.length === callsBeforeOffHostRepeat, 'INVALID_URL does not fetch');

const listed = textOf(await edgarGetCompanyFacts({ company: 'AAPL', search: 'revenue', limit: 10 }));
check(listed.meta.mode === 'list_concepts' && listed.items.some((r) => r.concept === 'Revenues') && !listed.items.some((r) => r.concept === 'Assets'), 'list mode search');
const values = textOf(await edgarGetCompanyFacts({ company: 'AAPL', concepts: ['Revenues', 'NoSuchConcept'], fiscalPeriod: 'FY', limit: 10 }));
check(values.meta.mode === 'values' && JSON.stringify(values.meta.missing_concepts) === '["NoSuchConcept"]', 'missing concept');
const fy2024 = values.items.find((r) => r.end === '2024-09-28');
check(fy2024 && fy2024.value === 390000000000 && fy2024.filed === '2024-12-01', 'dedupe keeps the later filing');
check(values.items.filter((r) => r.end === '2024-09-28').length === 1, 'one row per period when deduped');
const dupes = textOf(await edgarGetCompanyFacts({ company: 'AAPL', concepts: ['Revenues'], dedupe: false, limit: 10 }));
check(dupes.items.filter((r) => r.end === '2024-09-28').length === 2, 'dedupe false keeps both filings');
const unknownCik = await edgarListFilings({ company: '1' });
check(unknownCik.isError && textOf(unknownCik).error === 'NOT_FOUND', 'unknown numeric CIK is NOT_FOUND from SEC');
const unknownName = await edgarListFilings({ company: 'not-a-company' });
check(unknownName.isError && textOf(unknownName).error === 'COMPANY_NOT_FOUND', 'unknown name');

const frame = textOf(await edgarGetConceptAcrossCompanies({ concept: 'Assets', period: 'CY2023Q4I', limit: 10 }));
check(frame.items[0].rank === 1 && frame.items[0].entity_name === 'Apple Inc.' && frame.items[1].ticker === undefined && frame.items[1].cik === '0001045810', 'ranked by value');
check(frame.meta.period === 'CY2023Q4I' && frame.meta.unit === 'USD', 'frame meta');
const nvdaOnly = textOf(await edgarGetConceptAcrossCompanies({ concept: 'Assets', period: 'CY2023Q4I', companies: ['NVDA', 'not-a-company'], limit: 10 }));
check(nvdaOnly.total === 1 && nvdaOnly.items[0].rank === 1 && nvdaOnly.items[0].cik === '0001045810', 'company filter skips unknown names');
const page2 = textOf(await edgarGetConceptAcrossCompanies({ concept: 'Assets', period: 'CY2023Q4I', limit: 1, offset: 1 }));
check(page2.items[0].rank === 2 && page2.hasMore === false, 'rank is global across pages');
const byName = textOf(await edgarGetConceptAcrossCompanies({ concept: 'Assets', period: 'CY2023Q4I', sort: 'name', limit: 5 }));
check(byName.items[0].entity_name === 'Apple Inc.' && byName.items[1].entity_name === 'NVIDIA CORP', 'sort by name');

check(calls.every((c) => c.ua === SEC_USER_AGENT), 'User-Agent on every SEC call');
check(calls.every((c) => c.redirect === 'error'), 'redirects refused');
check(calls.every((c) => c.hasAuth === false), 'APIFY_TOKEN is not sent to SEC');
check(calls.every((c) => c.url.startsWith('https://www.sec.gov/') || c.url.startsWith('https://data.sec.gov/')), 'SEC hosts only');
check(!calls.some((c) => c.url.includes('api.apify.com')), 'free tools do not call Apify');

resetSecStateForTests();
globalThis.fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    check(headers.get('user-agent') === SEC_USER_AGENT, 'user-agent on oversized response');
    return new Response('{}', { status: 200, headers: { 'content-type': 'application/json', 'content-length': '99999999' } });
};
const huge = await edgarResolveCompany({ queries: ['AAPL'] });
const hugeBody = textOf(huge);
check(huge.isError && hugeBody.error === 'SEC_FETCH_FAILED' && hugeBody.retryable === false && hugeBody.message.startsWith('RESPONSE_TOO_LARGE'), 'oversized SEC body ' + hugeBody.error);

delete process.env.APIFY_TOKEN;
if (failures.length) {
    console.log('FAIL', failures.join('\n'));
    process.exit(1);
}
console.log('EDGAR PASS', calls.length, 'mocked SEC requests');
