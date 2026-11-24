/**
 * SEC EDGAR tool logic for the free edgar_* tools.
 * Network access goes through ./sec.ts only (www.sec.gov and data.sec.gov).
 */
import { errorResult, jsonResult, pagedResult, rowsResult, type ToolResult } from '../common.js';
import { parseFilingIndex } from './filing-index.js';
import {
    SEC_TICKERS_URL,
    SecHttpError,
    htmlToText,
    isMarkup,
    loadTickers,
    padCik,
    resolveCik,
    safeFilingFileName,
    secJson,
    secText,
    type TickerEntry,
} from './sec.js';

const INDEX_URL = /^https:\/\/www\.sec\.gov\/Archives\/edgar\/data\/\d+\/\d{18}\/[\d-]+-index\.html?$/;
const ARCHIVE_NAME = /^CIK\d{10}-submissions-\d{3}\.json$/;

function retryableSec(code: string, message: string): boolean {
    if (code !== 'SEC_FETCH_FAILED') return false;
    if (/^(HOST_NOT_ALLOWED|RESPONSE_TOO_LARGE|Unexpected SEC|SEC response was not JSON)/.test(message)) return false;
    return true;
}

export function secToolError(e: unknown): ToolResult {
    const err = e as { code?: string; message?: string; name?: string };
    if (err.code) {
        const message = err.message ?? String(e);
        return errorResult(err.code, message, retryableSec(err.code, message));
    }
    if (e instanceof SecHttpError && e.status === 404) return errorResult('NOT_FOUND', e.message, false);
    if (err.name === 'TimeoutError') return errorResult('SEC_FETCH_FAILED', 'SEC request timed out', true);
    const message = e instanceof Error ? e.message : String(e);
    return errorResult('SEC_FETCH_FAILED', message, retryableSec('SEC_FETCH_FAILED', message));
}

export function resolveCompanyQueries(rows: TickerEntry[], queries: string[], limit: number): Record<string, unknown>[] {
    const out: Record<string, unknown>[] = [];
    for (const query of queries) out.push(...resolveOne(rows, query, limit));
    return out;
}

function resolveOne(rows: TickerEntry[], query: string, limit: number): Record<string, unknown>[] {
    const q = query.trim();
    const base = { type: 'company_match', query: q, source_url: SEC_TICKERS_URL };
    const fmt = (r: TickerEntry, match: string) => ({
        ...base,
        match,
        cik: padCik(r.cik_str),
        ticker: r.ticker,
        name: r.title,
        submissions_url: `https://data.sec.gov/submissions/CIK${padCik(r.cik_str)}.json`,
    });
    if (/^\d{1,10}$/.test(q)) {
        const hit = rows.filter((r) => r.cik_str === Number(q));
        if (hit.length) return hit.slice(0, limit).map((r) => fmt(r, 'cik'));
    }
    const up = q.toUpperCase();
    const tick = rows.filter((r) => r.ticker.toUpperCase() === up);
    if (tick.length) return tick.slice(0, limit).map((r) => fmt(r, 'ticker'));
    const name = rows.filter((r) => r.title.toUpperCase().includes(up));
    if (name.length) return name.slice(0, limit).map((r) => fmt(r, 'name'));
    return [{ type: 'error', code: 'COMPANY_NOT_FOUND', message: `No SEC ticker map entry for: ${q}`, retryable: false, query: q }];
}

async function requireCompany(q: string): Promise<{ cik: string; ticker?: string; name?: string }> {
    const c = await resolveCik(q);
    if (!c) throw Object.assign(new Error(`No SEC company matches "${q}"`), { code: 'COMPANY_NOT_FOUND' });
    return c;
}

type Recent = Record<string, (string | number)[] | undefined>;
type Submissions = { cik: string; name: string; tickers?: string[]; filings: { recent: Recent; files?: { name: string }[] } };

export function filingRowsFromRecent(cik: string, r: Recent): Record<string, unknown>[] {
    const accessions = r.accessionNumber ?? [];
    const out: Record<string, unknown>[] = [];
    for (let i = 0; i < accessions.length; i++) {
        const acc = String(accessions[i]);
        const doc = String(r.primaryDocument?.[i] ?? '');
        const base = `https://www.sec.gov/Archives/edgar/data/${Number(cik)}/${acc.replace(/-/g, '')}`;
        const safeDoc = doc ? safeFilingFileName(doc) : undefined;
        out.push({
            accession_number: acc,
            form: r.form?.[i],
            filing_date: r.filingDate?.[i],
            report_date: r.reportDate?.[i] || null,
            primary_document: doc || null,
            primary_doc_description: r.primaryDocDescription?.[i] || null,
            items: r.items?.[i] || null,
            size_bytes: r.size?.[i] ?? null,
            document_url: safeDoc ? `${base}/${safeDoc}` : null,
            index_url: `${base}/${acc}-index.htm`,
        });
    }
    return out;
}

async function loadSubmissions(cik: string): Promise<Submissions> {
    return secJson<Submissions>(`https://data.sec.gov/submissions/CIK${cik}.json`);
}

async function allFilings(cik: string, includeOlder: boolean): Promise<{ sub: Submissions; rows: Record<string, unknown>[] }> {
    const sub = await loadSubmissions(cik);
    let rows = filingRowsFromRecent(cik, sub.filings.recent);
    if (includeOlder) {
        for (const f of sub.filings.files ?? []) {
            if (!ARCHIVE_NAME.test(f.name)) {
                throw Object.assign(new Error(`Unexpected SEC submissions archive name: ${f.name}`), { code: 'SEC_FETCH_FAILED' });
            }
            rows = rows.concat(filingRowsFromRecent(cik, await secJson<Recent>(`https://data.sec.gov/submissions/${f.name}`)));
        }
    }
    return { sub, rows };
}

export function filterFilings(
    rows: Record<string, unknown>[],
    formTypes: string[] | undefined,
    since: string | undefined,
    until: string | undefined,
): Record<string, unknown>[] {
    const forms = formTypes?.length ? new Set(formTypes.map((f) => f.toUpperCase())) : undefined;
    return rows
        .filter((r) => !forms || forms.has(String(r.form).toUpperCase()))
        .filter((r) => !since || String(r.filing_date) >= since)
        .filter((r) => !until || String(r.filing_date) <= until)
        .sort((a, b) => String(b.filing_date).localeCompare(String(a.filing_date)));
}

export function splitAccession(accessionNumber: string): { digits: string; dashed: string } {
    const digits = accessionNumber.replace(/-/g, '');
    return { digits, dashed: `${digits.slice(0, 10)}-${digits.slice(10, 12)}-${digits.slice(12)}` };
}

export function isAllowedIndexUrl(url: string): boolean {
    return INDEX_URL.test(url);
}

export function isAllowedDocumentUrl(url: string): boolean {
    return url.startsWith('https://www.sec.gov/Archives/');
}

export async function edgarResolveCompany(args: { queries: string[]; maxMatchesPerQuery?: number }): Promise<ToolResult> {
    try {
        const rows = await loadTickers();
        return rowsResult(resolveCompanyQueries(rows, args.queries, args.maxMatchesPerQuery ?? 5));
    } catch (e) {
        return secToolError(e);
    }
}

export async function edgarListFilings(args: {
    company: string;
    formTypes?: string[];
    since?: string;
    until?: string;
    includeOlder?: boolean;
    limit?: number;
    offset?: number;
}): Promise<ToolResult> {
    try {
        const c = await requireCompany(args.company);
        const { sub, rows } = await allFilings(c.cik, args.includeOlder ?? false);
        const filtered = filterFilings(rows, args.formTypes, args.since, args.until);
        return pagedResult(filtered, args.offset ?? 0, args.limit ?? 20, {
            cik: c.cik,
            name: sub.name,
            tickers: sub.tickers ?? [],
            source_url: `https://data.sec.gov/submissions/CIK${c.cik}.json`,
        });
    } catch (e) {
        return secToolError(e);
    }
}

export async function edgarGetFilingIndex(args: {
    indexUrl?: string;
    company?: string;
    accessionNumber?: string;
    docTypes?: string[];
    limit?: number;
    offset?: number;
}): Promise<ToolResult> {
    try {
        let url = args.indexUrl;
        if (!url) {
            if (!args.company || !args.accessionNumber) return errorResult('INVALID_INPUT', 'Provide indexUrl, or company + accessionNumber.');
            const c = await requireCompany(args.company);
            const { digits, dashed } = splitAccession(args.accessionNumber);
            url = `https://www.sec.gov/Archives/edgar/data/${Number(c.cik)}/${digits}/${dashed}-index.htm`;
        }
        if (!isAllowedIndexUrl(url)) {
            return errorResult('INVALID_URL', 'indexUrl must look like https://www.sec.gov/Archives/edgar/data/{cik}/{accession digits}/{accession}-index.htm');
        }
        const { text } = await secText(url);
        const { header, documents } = parseFilingIndex(text);
        if (!documents.length && !header.form) return errorResult('NOT_FOUND', `No filing index content at ${url}`);
        const types = args.docTypes?.length ? new Set(args.docTypes.map((t) => t.toUpperCase())) : undefined;
        const rows = documents.filter((d) => !types || types.has(String(d.doc_type ?? '').toUpperCase()));
        const accession = /\/(\d{10}-\d{2}-\d{6})-index\.html?$/.exec(url)?.[1] ?? null;
        return pagedResult(rows, args.offset ?? 0, args.limit ?? 100, { accession_number: accession, ...header, index_url: url });
    } catch (e) {
        return secToolError(e);
    }
}

async function findPrimaryDocument(cik: string, dashed: string): Promise<Record<string, unknown> | undefined> {
    const recent = await allFilings(cik, false);
    const hit = recent.rows.find((r) => r.accession_number === dashed);
    if (hit) return hit;
    const older = await allFilings(cik, true);
    return older.rows.find((r) => r.accession_number === dashed);
}

export async function edgarGetFilingDocument(args: {
    documentUrl?: string;
    company?: string;
    accessionNumber?: string;
    document?: string;
    offset?: number;
    maxChars?: number;
    raw?: boolean;
}): Promise<ToolResult> {
    try {
        let url = args.documentUrl;
        if (!url) {
            if (!args.company || !args.accessionNumber) return errorResult('INVALID_INPUT', 'Provide documentUrl, or company + accessionNumber.');
            const c = await requireCompany(args.company);
            const { digits, dashed } = splitAccession(args.accessionNumber);
            const base = `https://www.sec.gov/Archives/edgar/data/${Number(c.cik)}/${digits}`;
            if (args.document) {
                const name = safeFilingFileName(args.document);
                if (!name) return errorResult('INVALID_INPUT', 'document must be a single file name such as "ex99-1.htm", not a path.');
                url = `${base}/${name}`;
            } else {
                const hit = await findPrimaryDocument(c.cik, dashed);
                if (!hit) return errorResult('FILING_NOT_FOUND', `Accession ${dashed} not found for CIK ${c.cik}`);
                url = String(hit.document_url ?? `${base}/${dashed}.txt`);
            }
        }
        if (!isAllowedDocumentUrl(url)) return errorResult('INVALID_URL', 'documentUrl must start with https://www.sec.gov/Archives/');
        const { text: body, contentType } = await secText(url);
        const full = args.raw || !isMarkup(contentType, url) ? body : htmlToText(body);
        const start = Math.min(args.offset ?? 0, full.length);
        const chunk = full.slice(start, start + (args.maxChars ?? 20000));
        const hasMore = start + chunk.length < full.length;
        return jsonResult({
            document_url: url,
            content_type: contentType,
            total_chars: full.length,
            offset: start,
            returned_chars: chunk.length,
            hasMore,
            nextOffset: hasMore ? start + chunk.length : null,
            text: chunk,
        });
    } catch (e) {
        return secToolError(e);
    }
}

type FactPoint = { val: number; start?: string; end: string; fy?: number; fp?: string; form?: string; filed?: string; accn?: string; frame?: string };
type CompanyFacts = { cik: number; entityName: string; facts: Record<string, Record<string, { label?: string; description?: string; units: Record<string, FactPoint[]> }>> };

export function conceptListRows(data: CompanyFacts, taxonomy?: string, search?: string): Record<string, unknown>[] {
    const s = search?.toLowerCase();
    const taxes = Object.entries(data.facts ?? {}).filter(([t]) => !taxonomy || t === taxonomy);
    return taxes
        .flatMap(([t, cs]) =>
            Object.entries(cs).map(([name, v]) => ({
                taxonomy: t,
                concept: name,
                label: v.label ?? null,
                units: Object.keys(v.units),
                values: Object.values(v.units).reduce((n, a) => n + a.length, 0),
            })),
        )
        .filter((r) => !s || r.concept.toLowerCase().includes(s) || String(r.label ?? '').toLowerCase().includes(s))
        .sort((a, b) => a.concept.localeCompare(b.concept));
}

export function conceptValueRows(
    data: CompanyFacts,
    concepts: string[],
    opts: { taxonomy?: string; forms?: string[]; fiscalPeriod?: string; since?: string; dedupe?: boolean },
): { rows: Record<string, unknown>[]; missing: string[] } {
    const taxes = Object.entries(data.facts ?? {}).filter(([t]) => !opts.taxonomy || t === opts.taxonomy);
    const formSet = opts.forms?.length ? new Set(opts.forms.map((f) => f.toUpperCase())) : undefined;
    let rows: Record<string, unknown>[] = [];
    const missing: string[] = [];
    for (const concept of concepts) {
        const found = taxes.filter(([, cs]) => cs[concept]);
        if (!found.length) missing.push(concept);
        for (const [t, cs] of found) {
            const v = cs[concept]!;
            for (const [unit, pts] of Object.entries(v.units)) {
                let list = pts
                    .filter((p) => !formSet || formSet.has(String(p.form).toUpperCase()))
                    .filter((p) => !opts.fiscalPeriod || p.fp === opts.fiscalPeriod)
                    .filter((p) => !opts.since || p.end >= opts.since);
                if (opts.dedupe ?? true) {
                    const m = new Map<string, FactPoint>();
                    for (const p of list) {
                        const k = `${p.start ?? ''}|${p.end}`;
                        const prev = m.get(k);
                        if (!prev || String(p.filed) > String(prev.filed)) m.set(k, p);
                    }
                    list = [...m.values()];
                }
                rows = rows.concat(
                    list.map((p) => ({
                        taxonomy: t,
                        concept,
                        label: v.label ?? null,
                        unit,
                        value: p.val,
                        start: p.start ?? null,
                        end: p.end,
                        fy: p.fy ?? null,
                        fp: p.fp ?? null,
                        form: p.form ?? null,
                        filed: p.filed ?? null,
                        accession_number: p.accn ?? null,
                        frame: p.frame ?? null,
                    })),
                );
            }
        }
    }
    rows.sort((a, b) => String(b.end).localeCompare(String(a.end)) || String(a.concept).localeCompare(String(b.concept)));
    return { rows, missing };
}

export async function edgarGetCompanyFacts(args: {
    company: string;
    concepts?: string[];
    taxonomy?: string;
    search?: string;
    forms?: string[];
    fiscalPeriod?: 'FY' | 'Q1' | 'Q2' | 'Q3' | 'Q4';
    since?: string;
    dedupe?: boolean;
    limit?: number;
    offset?: number;
}): Promise<ToolResult> {
    try {
        const c = await requireCompany(args.company);
        const url = `https://data.sec.gov/api/xbrl/companyfacts/CIK${c.cik}.json`;
        const data = await secJson<CompanyFacts>(url);
        const meta = { cik: c.cik, name: data.entityName, source_url: url };
        if (!args.concepts?.length) {
            return pagedResult(conceptListRows(data, args.taxonomy, args.search), args.offset ?? 0, args.limit ?? 50, { ...meta, mode: 'list_concepts' });
        }
        const { rows, missing } = conceptValueRows(data, args.concepts, args);
        return pagedResult(rows, args.offset ?? 0, args.limit ?? 50, { ...meta, mode: 'values', missing_concepts: missing });
    } catch (e) {
        return secToolError(e);
    }
}

type Frame = {
    taxonomy: string;
    tag: string;
    ccp: string;
    uom: string;
    label: string;
    pts: number;
    data: { accn: string; cik: number; entityName: string; loc?: string; start?: string; end: string; val: number }[];
};

export function rankFrameRows(
    data: Frame['data'],
    sort: 'value_desc' | 'value_asc' | 'name',
): Record<string, unknown>[] {
    const ordered = [...data].sort((a, b) => (sort === 'name' ? a.entityName.localeCompare(b.entityName) : sort === 'value_asc' ? a.val - b.val : b.val - a.val));
    return ordered.map((d, i) => ({
        rank: i + 1,
        cik: padCik(d.cik),
        entity_name: d.entityName,
        value: d.val,
        start: d.start ?? null,
        end: d.end,
        location: d.loc ?? null,
        accession_number: d.accn,
    }));
}

export async function edgarGetConceptAcrossCompanies(args: {
    concept: string;
    period: string;
    unit?: string;
    taxonomy?: string;
    sort?: 'value_desc' | 'value_asc' | 'name';
    companies?: string[];
    limit?: number;
    offset?: number;
}): Promise<ToolResult> {
    try {
        const taxonomy = args.taxonomy ?? 'us-gaap';
        const unit = args.unit ?? 'USD';
        const url = `https://data.sec.gov/api/xbrl/frames/${taxonomy}/${args.concept}/${unit}/${args.period}.json`;
        const f = await secJson<Frame>(url);
        let data = f.data;
        if (args.companies?.length) {
            const ciks = new Set<number>();
            for (const q of args.companies) {
                const c = await resolveCik(q);
                if (c) ciks.add(Number(c.cik));
            }
            data = data.filter((d) => ciks.has(d.cik));
        }
        const rows = rankFrameRows(data, args.sort ?? 'value_desc');
        return pagedResult(rows, args.offset ?? 0, args.limit ?? 25, {
            taxonomy: f.taxonomy,
            concept: f.tag,
            label: f.label,
            unit: f.uom,
            period: f.ccp,
            source_url: url,
        });
    } catch (e) {
        return secToolError(e);
    }
}
