/**
 * SEC EDGAR tool registration.
 * Free tools call sec.gov / data.sec.gov only. edgar_batch_export is the one paid tool and uses the caller's APIFY_TOKEN.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { READ_ONLY_REMOTE, compact, limitArg, offsetArg, pagedOutputSchema, proxyActor, rowsOutputSchema } from '../common.js';
import { edgarGetCompanyFacts, edgarGetConceptAcrossCompanies, edgarGetFilingDocument, edgarGetFilingIndex, edgarListFilings, edgarResolveCompany } from './edgar.js';

export const EDGAR_ACTOR_ID = 'fairquery~edgar-company-facts-filings';
export const EDGAR_BATCH_PRICING =
    '$1.50 per 1,000 resolved companies + $1.00 per 1,000 filing rows + $0.20 per 1,000 fact rows + $2.00 per 1,000 text excerpts (+ $0.05 per 1,000 runs)';

const guide = (lines: Record<string, string>) => Object.entries(lines).map(([k, v]) => `${k}: ${v}`).join('\n');

const SEC_BEHAVIOR =
    'HTTPS only to www.sec.gov and data.sec.gov. User-Agent is "Fairquery info@getfairquery.com". At most 5 requests/second, shared by every free edgar_* tool. Redirects are refused. Responses are size-capped. The ticker map is cached for 6 hours. APIFY_TOKEN is not read.';

const companyArg = z
    .string()
    .min(1)
    .max(200)
    .describe('Required, 1-200 chars. Ticker ("AAPL", case-insensitive), CIK of 1-10 digits ("320193" or "0000320193"; any SEC filer, even without a ticker) or registrant-name fragment ("Apple"; the first SEC ticker-map match is used). Call edgar_resolve_company first if a name is ambiguous.');
const dateArg = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

export function registerEdgarTools(server: McpServer): void {
    server.registerTool(
        'edgar_resolve_company',
        {
            title: 'Resolve company to SEC CIK (free)',
            description: guide({
                WHAT: 'Resolve US company tickers, CIKs or name fragments to official SEC CIK numbers, tickers and registrant names using the SEC public ticker map (company_tickers.json).',
                WHEN: 'First, when you only need an identifier (for example "what is Nvidia\'s CIK?") or you must confirm which company a name refers to before fetching filings or facts.',
                'WHEN NOT': 'Not for filings (edgar_list_filings) or financial values (edgar_get_company_facts). Those tools already accept a ticker, CIK or name.',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: '"company_match" rows (cik zero-padded to 10 digits; match is cik, ticker or name) or one COMPANY_NOT_FOUND error row per unmatched query. Tool error: SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} This tool downloads the ticker map only. It covers SEC registrants that have a listed ticker, not delisted or private filers.`,
                PARAMETERS: 'queries: each string is resolved on its own, so one miss does not fail the batch. Precedence per query: an all-digit string is tried as a CIK first (leading zeros optional; it must be in the ticker map), then an exact ticker (case-insensitive; class shares use a dash, such as "BRK-B"), then a case-insensitive substring of the registrant name. The first rule that matches wins. maxMatchesPerQuery (1-25, default 5) caps rows of every query and matters for broad name fragments such as "bank" and for CIKs with several tickers (GOOG and GOOGL).',
                EXAMPLE: '{"queries":["NVDA","apple"]} -> {"count":2,"items":[{"type":"company_match","cik":"0001045810","ticker":"NVDA","name":"NVIDIA CORP","match":"ticker"}, ...]}',
            }),
            inputSchema: {
                queries: z
                    .array(z.string().min(1).max(200))
                    .min(1)
                    .max(50)
                    .describe('Required. 1-50 strings, 1-200 chars each: a ticker ("NVDA", "BRK-B"), a CIK of 1-10 digits ("1045810" or "0001045810") or a case-insensitive registrant-name fragment ("nvidia"). Example: ["NVDA","apple","320193"]'),
                maxMatchesPerQuery: z.number().int().min(1).max(25).default(5).describe('Optional integer 1-25, default 5. Max company_match rows returned per query (matters for name fragments and multi-ticker CIKs). Example: 10'),
            },
            outputSchema: rowsOutputSchema,
            annotations: { title: 'Resolve company to SEC CIK (free)', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarResolveCompany(args),
    );

    server.registerTool(
        'edgar_list_filings',
        {
            title: 'List SEC filings for a company',
            description: guide({
                WHAT: 'List one company\'s SEC EDGAR filings (newest first) with form type, filing and report dates, accession number and direct document URLs. Filter by form type and filing date, then page with limit and offset.',
                WHEN: 'To find which filings exist ("Apple\'s 10-Ks since 2020", "Tesla 8-Ks this year") and to get an accession_number or document_url for edgar_get_filing_document, or index_url for edgar_get_filing_index.',
                'WHEN NOT': 'For document text use edgar_get_filing_document. For XBRL numbers use edgar_get_company_facts. Many companies at once: edgar_get_concept_across_companies (free, one concept) or edgar_batch_export (paid).',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: 'One row per filing. document_url is null when SEC lists no primary document; index_url still lists every file. Errors: COMPANY_NOT_FOUND, NOT_FOUND, SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} Reads the data.sec.gov submissions API. includeOlder=false searches about the newest 1,000 filings.`,
                PARAMETERS: 'company: a numeric value is always a CIK; other text is matched as a ticker, then as a name fragment (first match). formTypes: exact, case-insensitive equality, so "10-K" does not include amendments; add "10-K/A" yourself. Insider filings are "4", proxies are "DEF 14A". since and until are inclusive and compare filing_date, not report_date. includeOlder (default false) also loads archived filings older than the newest ~1,000 (one extra SEC request per archive file). Filters run before paging. total is the filtered count, rows are newest first, and the next page is offset = nextOffset.',
                EXAMPLE: '{"company":"AAPL","formTypes":["10-K"],"since":"2020-01-01","limit":5} -> the 5 newest Apple 10-K rows with accession_number and document_url.',
            }),
            inputSchema: {
                company: companyArg,
                formTypes: z.array(z.string().min(1)).max(20).optional().describe('Optional, default omitted = all forms. 1-20 exact SEC form types (case-insensitive equality; amendments like "10-K/A" must be listed separately). Example: ["10-K","10-Q"], ["8-K"], ["4"], ["DEF 14A"]'),
                since: dateArg.optional().describe('Optional inclusive lower bound on filing_date, format YYYY-MM-DD (pattern ^\\d{4}-\\d{2}-\\d{2}$), e.g. "2020-01-01". Default: no lower bound.'),
                until: dateArg.optional().describe('Optional inclusive upper bound on filing_date, format YYYY-MM-DD (pattern ^\\d{4}-\\d{2}-\\d{2}$), e.g. "2024-12-31". Default: no upper bound.'),
                includeOlder: z.boolean().default(false).describe('Optional boolean, default false. true also loads the archived filings older than the ~1000 most recent (one extra SEC request per archive file). Example: true'),
                limit: limitArg(20, 200),
                offset: offsetArg,
            },
            outputSchema: pagedOutputSchema,
            annotations: { title: 'List SEC filings for a company', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarListFilings(args),
    );

    server.registerTool(
        'edgar_get_filing_index',
        {
            title: 'List the documents and exhibits of one SEC filing',
            description: guide({
                WHAT: 'List every file of one SEC filing from its EDGAR index page: the primary document, exhibits (EX-21 subsidiaries, EX-99.1 press release) and XBRL data files, with SEC document type, description, size and a direct URL, plus filing header facts (form, filing date, acceptance time, period of report, 8-K items, filers).',
                WHEN: 'When you need an exhibit or attachment rather than the primary document, or the 8-K item numbers. Pass a row\'s url to edgar_get_filing_document.',
                'WHEN NOT': 'To find filings use edgar_list_filings first. To read a document\'s text use edgar_get_filing_document. For financial values use edgar_get_company_facts.',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: 'One "filing_document" row per file, in SEC sequence order (documents, then data files). meta holds the filing header. Errors: INVALID_INPUT, INVALID_URL, COMPANY_NOT_FOUND, NOT_FOUND, SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} One GET of the {accession}-index.htm page. Company resolution may add one cached ticker-map request.`,
                PARAMETERS: 'Give either indexUrl (index_url from edgar_list_filings; it wins when present) or company together with accessionNumber (both required, otherwise INVALID_INPUT). company only locates the filing folder: any CIK that filed or co-filed the accession works. docTypes filters rows by exact, case-insensitive SEC document type ("EX-21" does not match "EX-21.1") before paging. meta.document_count is SEC\'s own count and ignores the filter. XBRL data-file doc_type values look like "EX-101.SCH" or "XML". url points at the raw file (the inline-XBRL viewer prefix is removed) and can be passed to edgar_get_filing_document as documentUrl.',
                EXAMPLE: '{"company":"AAPL","accessionNumber":"0000320193-24-000123","docTypes":["EX-21.1"]} -> one row with doc_type "EX-21.1" and a www.sec.gov Archives url. meta.form is "10-K".',
            }),
            inputSchema: {
                indexUrl: z.string().url().optional().describe('Optional (alternative to company + accessionNumber). index_url from edgar_list_filings; must start with https://www.sec.gov/Archives/edgar/data/ and end with -index.htm or -index.html (else INVALID_URL). Example: https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/0000320193-24-000123-index.htm'),
                company: z.string().min(1).max(200).optional().describe('Optional, 1-200 chars; required together with accessionNumber when indexUrl is omitted. Ticker ("AAPL"), CIK ("320193") or registrant-name fragment ("Apple"; the first SEC ticker-map match is used).'),
                accessionNumber: z.string().regex(/^\d{10}-?\d{2}-?\d{6}$/).optional().describe('Optional; required together with company when indexUrl is omitted. Format 10-2-6 digits with optional dashes (pattern ^\\d{10}-?\\d{2}-?\\d{6}$), e.g. "0000320193-24-000123" or "000032019324000123"'),
                docTypes: z.array(z.string().min(1).max(30)).max(50).optional().describe('Optional, default omitted = all files. 1-50 exact SEC document types, case-insensitive. Example: ["EX-21.1","EX-99.1"]'),
                limit: limitArg(100, 500),
                offset: offsetArg,
            },
            outputSchema: pagedOutputSchema,
            annotations: { title: 'List the documents of one SEC filing', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarGetFilingIndex(args),
    );

    server.registerTool(
        'edgar_get_filing_document',
        {
            title: 'Get SEC filing document text',
            description: guide({
                WHAT: 'Fetch the text of one SEC filing document from the EDGAR archives, converted from HTML to plain text and returned in character-paged chunks.',
                WHEN: 'To read the content of a filing (risk factors, MD&A, an 8-K press release). Identify it by documentUrl from edgar_list_filings, or by company + accessionNumber (the primary document, unless document names another file in that filing).',
                'WHEN NOT': 'To find which filings exist, use edgar_list_filings first. For structured financial values use edgar_get_company_facts.',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: 'One page of text. nextOffset is null on the last page. Errors: INVALID_INPUT, INVALID_URL, COMPANY_NOT_FOUND, FILING_NOT_FOUND, NOT_FOUND, SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} Large 10-Ks can exceed 500,000 characters; read them in pages. HTML and XML are converted to text unless raw is true. .htm files are treated as HTML even when the content type is missing.`,
                PARAMETERS: 'Give either documentUrl (it wins; company, accessionNumber and document are then ignored) or company + accessionNumber (both required, otherwise INVALID_INPUT). documentUrl must start with https://www.sec.gov/Archives/ (otherwise INVALID_URL). accessionNumber accepts dashed "0000320193-24-000123" or 18 digits. Without document, the filing\'s primary document is fetched (recent filings, then archived). document is a single file name in that folder, such as "ex99-1.htm", not a path. offset and maxChars are characters of the converted text, or of the raw body when raw is true. Loop with offset = nextOffset until hasMore is false. Do not mix offsets from raw and text mode. .txt files are returned unchanged in either mode.',
                EXAMPLE: '{"company":"AAPL","accessionNumber":"0000320193-24-000123","maxChars":20000} -> the first 20000 characters of the 10-K text, with nextOffset for the next page.',
            }),
            inputSchema: {
                documentUrl: z.string().url().optional().describe('Optional (alternative to company + accessionNumber). Full URL that must start with https://www.sec.gov/Archives/ (else INVALID_URL), usually document_url from edgar_list_filings. Example: https://www.sec.gov/Archives/edgar/data/320193/000032019324000123/aapl-20240928.htm'),
                company: z.string().min(1).max(200).optional().describe('Optional, 1-200 chars; required together with accessionNumber when documentUrl is omitted, ignored when documentUrl is given. Ticker ("AAPL"), CIK ("320193") or registrant-name fragment ("Apple"; the first SEC ticker-map match is used).'),
                accessionNumber: z.string().regex(/^\d{10}-?\d{2}-?\d{6}$/).optional().describe('Optional; required together with company when documentUrl is omitted. Format 10-2-6 digits with optional dashes (pattern ^\\d{10}-?\\d{2}-?\\d{6}$), e.g. "0000320193-24-000123" or "000032019324000123"'),
                document: z.string().max(200).optional().describe('Optional, <= 200 chars, used only with company + accessionNumber. Single file name inside the filing folder, e.g. "ex99-1.htm" (not a path). Default: the primary document'),
                offset: z.number().int().min(0).default(0).describe('Optional integer >= 0, default 0. Character offset into the (converted) document to start from; pass nextOffset from the previous page. Example: 20000'),
                maxChars: z.number().int().min(500).max(100000).default(20000).describe('Optional integer 500-100000, default 20000. Max characters returned in this page. Example: 50000'),
                raw: z.boolean().default(false).describe('Optional boolean, default false. true returns the raw HTML/XML body instead of extracted plain text (offsets then refer to the raw body)'),
            },
            outputSchema: {
                document_url: z.string(),
                content_type: z.string(),
                total_chars: z.number().int(),
                offset: z.number().int(),
                returned_chars: z.number().int(),
                hasMore: z.boolean(),
                nextOffset: z.number().int().nullable(),
                text: z.string(),
            },
            annotations: { title: 'Get SEC filing document text', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarGetFilingDocument(args),
    );

    server.registerTool(
        'edgar_get_company_facts',
        {
            title: 'Get XBRL financial facts for a company',
            description: guide({
                WHAT: 'Get reported XBRL financial data (us-gaap, ifrs-full, dei and others) for one company from the SEC companyfacts API, for example Assets, Revenues, NetIncomeLoss or EarningsPerShareDiluted.',
                WHEN: 'Two modes. Omit concepts to list the concepts the company reports (name, label, units, number of values). Pass concepts to get their time series, newest first, optionally filtered by form, fiscal period or date.',
                'WHEN NOT': 'For filing documents or text use edgar_list_filings and edgar_get_filing_document. To compare one concept across many companies use edgar_get_concept_across_companies (free) or edgar_batch_export (paid).',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: 'List mode: one row per concept (units and value count). Values mode: one row per reported value (start is null for instant concepts). Errors: COMPANY_NOT_FOUND, NOT_FOUND (no XBRL data), SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} One GET of the companyfacts JSON. Values are as reported, so the same period can appear in several filings until dedupe keeps the latest.`,
                PARAMETERS: 'concepts switches the mode. Omit it, or pass an empty list, for list mode (only taxonomy and search apply; forms, fiscalPeriod, since and dedupe are ignored). A non-empty list is values mode (search is ignored). Concept names are case-sensitive and must match the list exactly ("NetIncomeLoss", not "netincome"). Names the company never reported come back in meta.missing_concepts and do not fail the call. Many companies report revenue as "RevenueFromContractWithCustomerExcludingAssessedTax" rather than "Revenues", so run list mode with search "revenue" first. taxonomy applies in both modes. In values mode the filters combine with AND. forms matches the form that reported the value ("10-K" is annual). fiscalPeriod matches fp ("FY" is the full year; "Q4" is rarely reported on its own). since compares the period end date. dedupe true (the default) keeps one value per concept, unit and period (the latest filed). Set it false to see every filing\'s figure. Rows are sorted by period end, newest first, then paged.',
                EXAMPLE: '{"company":"MSFT","concepts":["Revenues"],"fiscalPeriod":"FY","limit":5} -> the 5 newest annual Revenues values in USD.',
            }),
            inputSchema: {
                company: companyArg,
                concepts: z.array(z.string().min(1)).max(25).optional().describe('Optional; omit = list mode. 1-25 exact, case-sensitive XBRL concept names = values mode. Example: ["Revenues","NetIncomeLoss","Assets"]'),
                taxonomy: z.string().optional().describe('Optional, default omitted = all taxonomies. Exact taxonomy key: "us-gaap", "ifrs-full", "dei" or "srt". Example: "us-gaap"'),
                search: z.string().optional().describe('Optional, list mode only. Case-insensitive substring matched against concept name or label. Example: "revenue"'),
                forms: z.array(z.string()).optional().describe('Optional, values mode only, default all forms. Form types of the reporting filing (case-insensitive), e.g. ["10-K"] for annual or ["10-Q"] for quarterly figures'),
                fiscalPeriod: z.enum(['FY', 'Q1', 'Q2', 'Q3', 'Q4']).optional().describe('Optional, values mode only, one of "FY" | "Q1" | "Q2" | "Q3" | "Q4"; default all periods. Example: "FY"'),
                since: dateArg.optional().describe('Optional, values mode only. Keep values whose period end date >= this date, format YYYY-MM-DD, e.g. "2021-01-01"'),
                dedupe: z.boolean().default(true).describe('Optional boolean, values mode only, default true = one value per concept/unit/period (latest filed); false = every reported value including repeats from later filings'),
                limit: limitArg(50, 500),
                offset: offsetArg,
            },
            outputSchema: pagedOutputSchema,
            annotations: { title: 'Get XBRL financial facts for a company', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarGetCompanyFacts(args),
    );

    server.registerTool(
        'edgar_get_concept_across_companies',
        {
            title: 'Compare one XBRL concept across all companies',
            description: guide({
                WHAT: 'Cross-company query: one XBRL concept (Revenues, Assets, NetIncomeLoss) for one calendar period for every SEC filer that reported it, from the SEC frames API. Sortable and paged.',
                WHEN: 'Free multi-company screening and peer comparison, such as the largest filers by total assets at the end of 2023, or net income of all filers in CY2023.',
                'WHEN NOT': 'For one company\'s time series use edgar_get_company_facts. For filings use edgar_list_filings.',
                COST: 'Free. Direct sec.gov requests from this MCP server. No APIFY_TOKEN and no Apify billing.',
                RETURNS: 'Ranked rows, one per filer. meta names the frame and its source_url. Errors: NOT_FOUND (no such concept, unit or period frame), SEC_FETCH_FAILED (retryable).',
                BEHAVIOR: `${SEC_BEHAVIOR} One frame download per call, plus the cached ticker map when companies is set. rank is assigned after the company filter and the sort, then limit/offset page those rows.`,
                PARAMETERS: 'period must match the concept. Flow items (Revenues, NetIncomeLoss) use a duration such as "CY2023" or "CY2023Q2". Balance-sheet items (Assets, Liabilities, StockholdersEquity) need an instant such as "CY2023Q4I". The wrong kind returns NOT_FOUND. Calendar periods are SEC-aligned approximations of each filer\'s fiscal period. concept, unit and taxonomy are case-sensitive and must exist together: money uses "USD" (the default), EPS uses "USD-per-shares", share counts use "shares", ratios use "pure". dei concepts need taxonomy "dei". companies filters the frame after download (ticker, CIK or name; unresolvable entries are skipped). rank 1 is the first row after the chosen sort. value_desc puts the largest value first.',
                EXAMPLE: '{"concept":"Assets","period":"CY2023Q4I","limit":10} -> the top 10 filers by total assets at the end of 2023.',
            }),
            inputSchema: {
                concept: z.string().min(1).describe('Required. Exact XBRL concept name, case-sensitive, e.g. "Assets", "Revenues", "NetIncomeLoss"'),
                period: z.string().regex(/^CY\d{4}(Q[1-4]I?)?$/).describe('Required. Calendar frame, pattern ^CY\\d{4}(Q[1-4]I?)?$: "CY2023" = annual duration, "CY2023Q2" = quarterly duration, "CY2023Q4I" = instant at quarter end (balance-sheet items)'),
                unit: z.string().default('USD').describe('Optional, default "USD". Case-sensitive unit of measure: "USD", "USD-per-shares" (EPS), "shares", "pure" (ratios), or another currency code such as "EUR"'),
                taxonomy: z.string().default('us-gaap').describe('Optional, default "us-gaap". One of "us-gaap", "ifrs-full", "dei", "srt"'),
                sort: z.enum(['value_desc', 'value_asc', 'name']).default('value_desc').describe('Optional, one of "value_desc" | "value_asc" | "name", default "value_desc" (largest first); "name" = entity name A-Z'),
                companies: z.array(z.string().min(1)).max(50).optional().describe('Optional, default omitted = all filers. 1-50 tickers, CIKs or name fragments to keep. Example: ["AAPL","MSFT","GOOGL"]'),
                limit: limitArg(25, 500),
                offset: offsetArg,
            },
            outputSchema: pagedOutputSchema,
            annotations: { title: 'Compare one XBRL concept across all companies', ...READ_ONLY_REMOTE },
        },
        async (args) => edgarGetConceptAcrossCompanies(args),
    );

    server.registerTool(
        'edgar_batch_export',
        {
            title: 'Batch export filings and facts via Apify Actor (paid)',
            description: guide({
                WHAT: 'Bulk export, paid via Apify, of structured SEC EDGAR data for up to 50 US companies in one call: entity metadata, recent filings (10-K, 10-Q, 8-K, S-1, DEF 14A) with document URLs, XBRL financial facts (Assets, Revenues, NetIncomeLoss, EarningsPerShareDiluted) and optional plain-text excerpts of primary filing documents.',
                WHEN: 'Only when you need filing and/or fact rows for 5 or more companies in one dataset, or text excerpts in bulk. mode "filings" is filing history and links, "facts" is financial numbers, "both" is both.',
                'WHEN NOT': 'Interactive lookups or 1-4 companies: use the free edgar_* tools (same SEC data). Not for real-time quotes, prices, options, non-US companies or investment advice.',
                COST: `Paid, billed to YOUR Apify account via your APIFY_TOKEN: ${EDGAR_BATCH_PRICING}. Example: 1 company, 5 filings, 3 metrics x 4 values ~ $0.009. 2 companies, facts mode, 1 metric, 4 values ~ $0.005.`,
                RETURNS: 'Paged rows of type company, filing, fact, text_excerpt or error. Error rows carry code (INPUT_EMPTY, COMPANY_NOT_FOUND, RESOLVE_FAILED, SUBMISSIONS_FETCH_FAILED, FACTS_FETCH_FAILED, EXCERPT_FETCH_FAILED) and retryable, so one unresolvable company does not fail the call. Tool errors: APIFY_TOKEN_MISSING, APIFY_TOKEN_INVALID, APIFY_PAYMENT_REQUIRED, APIFY_ACTOR_RUN_FAILED, APIFY_TIMEOUT.',
                BEHAVIOR: 'Runs the Fairquery Apify Actor fairquery/edgar-company-facts-filings with your APIFY_TOKEN. The Actor queries sec.gov (throttled to at most 5 requests/second). This tool does not call SEC itself. A typical run is 5-60 seconds; the call waits up to 300 seconds. Free edgar_* tools never read APIFY_TOKEN.',
                PARAMETERS: 'companies: each entry is resolved by the Actor as a ticker, CIK or name fragment and billed once when resolved. Unresolvable entries yield a COMPANY_NOT_FOUND row and are not billed as a company. mode controls which other parameters apply. formTypes, since, maxFilingsPerCompany and includeTextExcerpt / excerptMaxChars affect "filings" and "both" only. metrics and maxFactsPerMetric affect "facts" and "both" only. Billed rows are resolved companies, plus filing rows, plus fact rows, plus one excerpt per filing row when includeTextExcerpt is true. Omitted optional fields use the Actor defaults: formTypes ["10-K","10-Q","8-K"] (pass [] for every form), maxFilingsPerCompany 5, metrics Assets, NetIncomeLoss, EarningsPerShareDiluted and Revenues (pass [] for a built-in 10-concept set), maxFactsPerMetric 4, excerptMaxChars 2000. since compares filing_date (inclusive). metrics are case-sensitive us-gaap or dei names. excerptMaxChars outside 200-20000 fails the Actor\'s input check. limit and offset only page rows after the run: every call runs and bills the Actor again, including a call that only changes offset, so pick a limit that covers the rows you need.',
                EXAMPLE: '{"companies":["AAPL","MSFT"],"mode":"facts","metrics":["Revenues"],"maxFactsPerMetric":4} -> company and fact rows (about $0.005).',
            }),
            inputSchema: {
                companies: z.array(z.string().min(1)).min(1).max(50).describe('Required. 1-50 tickers ("AAPL"), CIKs ("320193") or company name fragments ("Apple"); billed once per resolved company. Example: ["AAPL","MSFT"]'),
                mode: z.enum(['filings', 'facts', 'both']).default('both').describe('Optional, one of "filings" | "facts" | "both", default "both". "filings" = filing rows only, "facts" = XBRL fact rows only; a company row is always included when resolved. Example: "facts"'),
                formTypes: z.array(z.string()).optional().describe('Optional; omitted = Actor default ["10-K","10-Q","8-K"], [] = all forms. Exact form types (case-insensitive), e.g. ["10-K","10-Q"] or ["8-K"]. Ignored when mode="facts".'),
                since: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional().describe('Optional, default no lower bound. Only filings with filing date >= this date, format YYYY-MM-DD (pattern ^\\d{4}-\\d{2}-\\d{2}$), e.g. "2023-01-01". Ignored when mode="facts".'),
                maxFilingsPerCompany: z.number().int().min(1).max(100).optional().describe('Optional integer 1-100, default 5 (Actor default). Max filing rows per company, newest first; each row is billed. Example: 3'),
                metrics: z.array(z.string()).optional().describe('Optional; omitted = Actor default ["Assets","NetIncomeLoss","EarningsPerShareDiluted","Revenues"], [] = built-in 10-concept set. Case-sensitive us-gaap/dei concept names. Example: ["Assets","Revenues"]. Ignored when mode="filings".'),
                maxFactsPerMetric: z.number().int().min(1).max(50).optional().describe('Optional integer 1-50, default 4 (Actor default). Most-recent values kept per concept and unit; each fact row is billed. Example: 4'),
                includeTextExcerpt: z.boolean().optional().describe('Optional boolean, default false. true adds a billed plain-text excerpt row of each filing\'s primary document (slower). Ignored when mode="facts".'),
                excerptMaxChars: z.number().int().min(100).max(50000).optional().describe('Optional integer, default 2000 characters per excerpt; the Actor accepts 200-20000 (values outside fail its input validation). Only used with includeTextExcerpt=true. Example: 5000'),
                limit: limitArg(100, 1000),
                offset: offsetArg,
            },
            outputSchema: pagedOutputSchema,
            annotations: { title: 'Batch export filings and facts via Apify Actor (paid)', ...READ_ONLY_REMOTE },
        },
        async ({ limit, offset, ...args }) => proxyActor(EDGAR_ACTOR_ID, compact({ ...args, mode: args.mode ?? 'both' }), offset, limit, { pricing: EDGAR_BATCH_PRICING }),
    );
}
