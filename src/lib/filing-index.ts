/**
 * Parser for the public SEC EDGAR filing index page ({accession}-index.htm).
 * Pure function so it can be tested on a fixture without calling SEC.
 */
const decode = (s: string) =>
    s
        .replace(/<[^>]+>/g, ' ')
        .replace(/&nbsp;|&#160;/gi, ' ')
        .replace(/&amp;/g, '&')
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/\s+/g, ' ')
        .trim();

export type FilingDocument = {
    type: 'filing_document';
    seq: number | null;
    description: string | null;
    document: string;
    doc_type: string | null;
    size_bytes: number | null;
    section: 'document' | 'data';
    inline_xbrl: boolean;
    url: string;
};

export function parseFilingIndex(html: string): { header: Record<string, unknown>; documents: FilingDocument[] } {
    const info: Record<string, string> = {};
    for (const m of html.matchAll(/<div class="infoHead">([\s\S]*?)<\/div>\s*<div class="info">([\s\S]*?)<\/div>/g)) {
        info[decode(m[1] ?? '')] = (m[2] ?? '').replace(/<br\s*\/?>/gi, '\n');
    }
    const form = /<div id="formName">\s*<strong>\s*Form\s+([^<]+?)\s*<\/strong>\s*-?\s*([^<]*)/i.exec(html);
    const filers = [...html.matchAll(/<span class="companyName">([\s\S]*?)<acronym title="Central Index Key">CIK<\/acronym>:\s*<a[^>]*>(\d{10})/g)].map((m) => {
        const raw = decode(m[1] ?? '');
        const role = /\(([^)]+)\)\s*$/.exec(raw);
        return { name: raw.replace(/\s*\([^)]+\)\s*$/, ''), role: role ? role[1] : null, cik: m[2] };
    });
    const items = info.Items
        ? info.Items.split('\n')
              .map((s) => decode(s))
              .filter(Boolean)
        : [];
    const documents: FilingDocument[] = [];
    for (const t of html.matchAll(/<table class="tableFile" summary="([^"]*)">([\s\S]*?)<\/table>/g)) {
        const section = /data/i.test(t[1] ?? '') ? 'data' : 'document';
        for (const r of (t[2] ?? '').matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)) {
            const cells = [...(r[1] ?? '').matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map((c) => c[1] ?? '');
            if (cells.length < 5) continue;
            const href = /href="([^"]+)"/.exec(cells[2] ?? '')?.[1];
            if (!href) continue;
            const path = href.replace(/^\/ix\?doc=/, '');
            const url = path.startsWith('http') ? path : `https://www.sec.gov${path}`;
            const seqText = decode(cells[0] ?? '');
            const sizeText = decode(cells[4] ?? '');
            const seq = Number(seqText);
            const size = Number(sizeText);
            documents.push({
                type: 'filing_document',
                seq: Number.isFinite(seq) && seqText !== '' ? seq : null,
                description: decode(cells[1] ?? '') || null,
                document: decode((cells[2] ?? '').replace(/<span[\s\S]*?<\/span>/g, '')),
                doc_type: decode(cells[3] ?? '') || null,
                size_bytes: Number.isFinite(size) && sizeText !== '' ? size : null,
                section,
                inline_xbrl: /iXBRL/.test(cells[2] ?? ''),
                url,
            });
        }
    }
    const val = (k: string) => (info[k] !== undefined ? decode(info[k]) || null : null);
    return {
        header: {
            form: form ? decode(form[1] ?? '') : null,
            form_description: form ? decode(form[2] ?? '').replace(/:\s*$/, '') || null : null,
            filing_date: val('Filing Date'),
            accepted: val('Accepted'),
            period_of_report: val('Period of Report'),
            effective_date: val('Effectiveness Date'),
            items,
            document_count: val('Documents') ? Number(val('Documents')) : null,
            filers,
        },
        documents,
    };
}
