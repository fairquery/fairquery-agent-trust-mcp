# Changelog

## 1.1.13 - 2026-10-26

**Do not npm publish.** Do not publish to the MCP Registry (`mcp-publisher`). Do not deploy a Worker. This change is the code and the Origin pull request. npm publish and Registry publish stay a manual Fairquery maintainer step.

- `mcp_server_precheck` adds `meta.verdict` (`ok`, `review`, or `block`) and `meta.why` (up to three plain findings). Critical or high is `block`. Medium is `review`. Low or none is `ok`. `not_assessed` is `review` and is never `ok`.
- A `packageName` that is not on disk is read from the public npm registry. The tool GETs the packument on `registry.npmjs.org`, then the tarball on that same host, and unpacks only `package.json`, `manifest.json` and `server.json` in memory. It does not install the package and does not run lifecycle scripts. Maintainer emails are removed. Requests are serial and send `User-Agent: Fairquery (info@getfairquery.com)`. `remoteUrl` is not implemented: the call returns `REMOTE_URL_NOT_SUPPORTED` and opens no connection.
- Free `osv_install_verdict`. Up to 50 npm or PyPI packages. OSV `querybatch` (including `MAL-` ids) plus public registry JSON (`registry.npmjs.org/{name}`, `pypi.org/pypi/{name}/json`). Each row is `install`, `pin`, `block` or `not_assessed`, with `why`, `pin_to`, `fix_command`, `malicious`, `deprecated`, `license`, `published_days_ago` and advisory IDs. A `MAL-` id blocks. A vulnerability with no non-vulnerable published version blocks. A vulnerability with a fixed published version pins. Deprecated and under-7-day versions are named in `why`. Unknown is `not_assessed` and is never `install`. `malicious` is true only for an OSV `MAL-` record. Not a guarantee. No `www.npmjs.com`, no PyPI HTML, no `/simple/`, no install.
- Paid `competitor_digest`. Starts `fairquery/competitor-change-tracker` with `mode: "digest"` on the caller's `APIFY_TOKEN`, under a named watchlist. Baselines stay in a named key-value store in that Apify account (`fairquery-competitor-tracker`, or `fairquery-competitor-tracker-<name>`). Digest rows are returned. Nothing is sent to a Fairquery host. Price, per 1,000: $0.30 pages checked, $4.90 changes reported, $5.90 pages rendered. Job and tech lookups inside the digest are on by default and are extra Actor charges.

## 1.1.12 - 2026-10-26

**Do not npm publish.** npm publish and MCP Registry publish (`mcp-publisher`) are Fairquery maintainer-only. This change is the code and the Origin pull request. It does not publish the package.

- Free SEC EDGAR tools, no `APIFY_TOKEN`. They call only `https://www.sec.gov` and `https://data.sec.gov`, send User-Agent `Fairquery info@getfairquery.com`, stay at or under 5 requests/second, refuse redirects, and cap response size. A document or index URL you pass must stay on `https://www.sec.gov/Archives/`.
  - `edgar_resolve_company` — ticker, CIK or name fragment to a 10-digit CIK.
  - `edgar_list_filings` — one company's filings, with form and date filters.
  - `edgar_get_filing_index` — documents and exhibits of one filing.
  - `edgar_get_filing_document` — filing text, paged by character, HTML converted to text.
  - `edgar_get_company_facts` — XBRL concepts and values for one company.
  - `edgar_get_concept_across_companies` — one concept for one calendar period across filers.
- Paid `edgar_batch_export` runs the Apify Actor `fairquery/edgar-company-facts-filings` with the caller's own `APIFY_TOKEN`. Free edgar tools never read that token. Use it for 5 or more companies, or for bulk text excerpts.

## 1.1.11 - 2026-10-26
- `trust_screen_lead` lead rows add `go_nogo`: `"go"` only when `decision` is `"pass"`; `"no_go"` when `decision` is `"review"` or `"block"`. `decision` (`pass` | `review` | `block`) and `reasons[]` are unchanged. `"go"` is not legal clearance, not permission to auto-onboard, and not permission to auto-deny without human review. Not a certified KYC/AML service and not for FCRA eligibility decisions. Every response still includes the existing sanctions disclaimer (not a certified screening service; review every potential match manually). This changelog entry does not publish the package. npm publish and MCP Registry publish stay a manual Fairquery maintainer step.

## 1.1.10 - 2026-10-26
- Free local PII scan and redact: Asia national-ID pack. India Aadhaar (Verhoeff), PAN (holder type; the scheme has no checksum) and GSTIN (mod 36); Korea RRN (mod 11 and a real birth date; post-October 2020 random numbers have no check digit and are not matched); Japan My Number (check digit); Singapore NRIC/FIN including the M series; Vietnam CCCD (province code, century/gender digit, birth year; no checksum, medium confidence); Taiwan national ID (mod 10); China resident ID (ISO 7064 mod 11-2, province, birth date). Failed checks are ignored. These types are high risk and the mask style keeps the last four characters.

## 1.1.9 - 2026-10-24
- New tool `mcp_server_precheck`. Free by default: pass a tools/list, a local path, or a package name that is already on disk. The tool reads a tool list or an allowlisted manifest (`package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `manifest.json`, `server.json`) and flags injection phrasing, concealed characters, hidden markup and cross-server shadowing. Tool names and descriptions are not sent anywhere. The package is not installed, started or executed.
- Optional `auditDependencies: true` reuses the OSV Actor behind `osv_audit_dependencies` (your `APIFY_TOKEN`, billed to your Apify account) on a local `package.json` or lockfile, and adds license and npm publish-age facts. Publish age is a public `registry.npmjs.org` lookup of the package name only, and it is skipped when `package.json` says `"private": true`. With no token the local scan still returns and the audit row is `APIFY_TOKEN_MISSING`.

## 1.1.8 - 2026-10-24
- Dependencies only, so a later publish can ship a clean production audit. Tool names, limits, prices, and successful results are unchanged.
  - `zod` ^3.25.0 -> ^4.6.7. GHSA-mrhx-c7xc-m3w5 (high) covers every release below 4.6.6, including all of Zod 3; there is no patched 3.x. `@modelcontextprotocol/sdk` already accepts Zod 4 (`^3.25 || ^4.0`). Invalid-argument text reported by the SDK now uses Zod 4 wording.
  - `overrides.body-parser` ^2.4.0. GHSA-27r3-jxmh-p828 (high) is fixed in 2.4.0. Express 5.3.0, via the MCP SDK, already allows `body-parser` ^2.3.0.
  - `overrides.fast-uri` ^3.1.9. GHSA-w74x-v6f9-j3xg (moderate) and the three related fast-uri advisories are fixed in 3.1.9. ajv 8 depends on `fast-uri` ^3.0.1, so this stays on the compatible 3.x line. fast-uri 4.x is a breaking major and is not required.

## 1.1.7 - 2026-10-24
- Wording only (prices unchanged): paid-tool COST text and the `paid_pricing` catalog now use per-1,000 dollars and cents, matching the README. A per-unit amount under one cent is stated per 1,000 units. The email and OSV per-run start fee is $0.05 per 1,000 runs; the sanctions per-run fee is $7.00 per 1,000 runs ($7.00 per 1,000 calls on `trust_screen_lead`). Worked examples that already round to whole cents are unchanged.

## 1.1.5 - 2026-10-20
- Contact metadata: the package `author` is now `{"name":"Fairquery","email":"info@getfairquery.com"}`; the MCPB manifest and Cursor plugin author emails are info@getfairquery.com.
- Tool text only (Glama conciseness pass; no tool names, schemas, limits, behavior or prices changed): removed repeated text from tool descriptions.
  - pii_scan_text / pii_redact_text: "runs on your machine" and the 50 / 200,000 / 500,000 size limits are no longer restated (they are in the title, BEHAVIOR and the `texts` schema); pii_redact_text WHAT no longer repeats the cross-document placeholder rule from PARAMETERS.
  - pii_guard_documents: WHEN no longer repeats the free sibling tools from WHEN NOT; PARAMETERS no longer restates mode, returnPlaceholderMap, detectNames/detectAddresses, entityTypes and allowList semantics that the input schema already gives.
  - email_check_syntax: the "never valid" / dns_checked statement now appears only under RETURNS.
  - email_validate_deliverability: the free email_check_syntax alternative is named once (WHEN NOT).
  - osv_query_packages: PARAMETERS no longer restates the ecosystem aliases and exact-version rule from the schema (the false-"safe" warning for ranges stays).
  - osv_get_vulnerability: "free", "in parallel" and the 25-ID cap are stated once.

## 1.1.4 - 2026-10-19
- Metadata only (no code, tool, schema, limit or price changes): `mcpName` is now `com.getfairquery/agent-trust-mcp`. The official MCP Registry entry moved to the getfairquery.com domain namespace; the old `io.github.fairquery/fairquery-agent-trust-mcp` entry is no longer updated.

## 1.1.3 - 2026-10-19
- Metadata and docs only (no code, tool, schema, limit or price changes): `homepage` and `bugs` now point to getfairquery.com (support: info@getfairquery.com), the `repository` field is removed, and README/SECURITY links point to getfairquery.com. Gemini CLI setup now uses `~/.gemini/settings.json` with the npm package.

## 1.1.2 - 2026-10-18
- Packaging only (no code, tool, schema, limit or price changes):
  - `gemini-extension.json` at the repo root: install as a Gemini CLI extension from the source repository (no longer available; see the README for Gemini CLI setup via `~/.gemini/settings.json`). It runs `npx -y @fairquery/agent-trust-mcp@1.1.2` and asks for one optional, sensitive setting (your own `APIFY_TOKEN`; leave it empty for the free tools).
  - `.mcp.json` and `.cursor-plugin/plugin.json` at the repo root for Cursor plugin directories (cursor.directory).

## 1.1.1 - 2026-10-18
- Tool text only (disambiguation pass; no tool names, schemas, limits or prices changed):
  - New server `instructions`: one rule for every free/paid pair (start free, pay only for what the paid tool adds) and the order of tools per group (pii, email, sanctions, osv), plus when trust_screen_lead is the right choice.
  - trust_screen_lead WHEN NOT names the single-check tools (email_validate_deliverability, sanctions_screen_names); those two now point to trust_screen_lead for leads that need both checks.
  - pii_guard_documents WHEN NOT points to pii_restore_text for restoring placeholders.
- Docs/CI: SECURITY.md supported versions (latest 1.1.x) and pii_restore_text in the no-network list; security contact info@getfairquery.com; Dependabot config; manual npm release workflow with provenance and a CycloneDX SBOM (inactive until an NPM_TOKEN secret is added).

## 1.1.0 - 2026-10-18
- New free tool `pii_restore_text`: puts original values back into texts (typically an LLM answer) that contain placeholders such as [EMAIL_1], using meta.placeholder_map from pii_redact_text (or placeholder_map from pii_guard_documents). Exact, case-sensitive, longest-key-first single pass; reports `unknown_placeholders` the map does not cover. 100% local, no token.
- pii_redact_text PARAMETERS point to it instead of "restore answers yourself by string replacement".
- manifest.json lists the tool; smoke and live tests cover the round trip, unknown placeholders, single-pass and regex-special keys.

## 1.0.9 - 2026-10-18
- Tool text only (Glama conciseness pass): BEHAVIOR no longer restates the read-only / idempotent annotations (only real exceptions stay, e.g. the per-call salt of redactionStyle "hash", live DNS, list snapshots); RETURNS no longer repeats field lists that `outputSchema` already defines; "free", token and limit statements appear once per tool; trust_screen_lead prices appear only under COST; sanctions_list_sources RETURNS no longer mentions pricing.
- Disambiguation: pii_guard_documents, email_validate_deliverability and osv_audit_dependencies now start WHEN with when to pick them over their free counterpart; email_check_syntax states it is synchronous with no rate limit (10,000 addresses well under a second).
- No tool names, input or output schemas, limits, behavior or prices changed.

## 1.0.8 - 2026-10-18
- Metadata only: the Fairquery blog moved to https://getfairquery.com, so `homepage` (npm), `websiteUrl` (MCP Registry) and the MCPB manifest author URL, homepage and privacy policy now point there (old fairquery.github.io links 301). No tool, input, limit or price changes.
- Packaging: `npm run build:mcpb` also builds `<name>-smithery.mcpb` for Smithery uploads. Smithery CLI 1.2.0 passes manifest `tools` straight into an MCP server card, and Smithery's API rejects tools that have no `inputSchema` (`400 Invalid input: expected object, received undefined`, once per tool). The MCPB 0.3 manifest allows only `name`/`description`, so the variant adds each tool's `inputSchema`/`outputSchema`/`annotations` from the server's own `tools/list`, and changes nothing else. `test:mcpb` checks both bundles, the Smithery card (valid MCP Tools, optional `apify_token`), and that the two differ only in those tool schemas.

## 1.0.7 - 2026-10-18
- Fix: an empty, placeholder or unsubstituted `APIFY_TOKEN` (for example `""`, `${user_config.apify_token}` as passed by Smithery's local runner when the optional token setting is left blank, `<optional-your-apify-token>` copied from the README, `{{APIFY_TOKEN}}`, `$APIFY_TOKEN`, `%APIFY_TOKEN%`, `undefined`, `null`) is now treated as missing, so paid tools return `APIFY_TOKEN_MISSING` locally instead of calling Apify and failing with `APIFY_TOKEN_INVALID`. Surrounding whitespace and one layer of quotes are stripped from real tokens. The token is never logged.
- Tests: `scripts/test-token.mjs` (unit cases plus Smithery-runner and MCPB-host emulation of the manifest's `mcp_config`), run by `npm run smoke` and by `npm run test:mcpb` against the unpacked bundle.
- Packaging: `manifest.json` (MCPB manifest 0.3), `assets/icon.png`, `npm run build:mcpb` and `npm run test:mcpb` to build and test a local-install `.mcpb` bundle (for Smithery's local install and MCPB-aware clients). `APIFY_TOKEN` is an optional, sensitive user setting that defaults to empty. No tool, input, limit or price changes.

## 1.0.6 - 2026-10-17
- Metadata only: more npm keywords (mcp-server, claude, cursor, pii-redaction, sanctions-screening, kyc, aml, cve, llm-security, ...), `homepage` points to the setup guide, `bugs` URL, and `websiteUrl` in the MCP Registry entry. No behavior, input, limit or price changes.

## 1.0.5 - 2026-10-17
- Prices: tool COST text updated to the new Fairquery Actor prices (effective 2026-10-17): email $0.79 per 1,000 emails (was $2.00), sanctions $3.00 per 1,000 names + $7.00 per 1,000 runs (was $5.00 per 1,000 names + $0.05 per 1,000 runs), PII guard $1.50 per 1,000 docs + $0.20 per 1,000 findings (was $3.00 + $0.50), OSV $0.50 per 1,000 packages + $1.50 per 1,000 vulnerabilities (was $0.90 + $2.80). Worked examples recomputed.
- Tool text: sanctions lists now come from a cache in your Apify account that is at most 6 h old (otherwise re-downloaded), and every row reports each list's publication date. No behavior, input or limit changes in this package.

## 1.0.4 - 2026-10-17
- Docs: install snippets for Claude Desktop, Cursor and VS Code now use the npm package (`npx -y @fairquery/agent-trust-mcp`) instead of `github:fairquery/...`, plus a one-line quick start.
- Docs: new "When to use which tool" table in the README.
- Tool text: `sanctions_screen_names` now says list loading usually takes 10-40 s and can take up to ~60 s. No behavior, input, limit or price changes.

## 1.0.3 - 2026-10-17
- Docs only (Glama TDQS "Parameters"): every tool's PARAMETERS line now explains what the input schema cannot: cross-field rules (one of texts/documentUrls, names/queries, packages/manifestText), which options are ignored in which mode, normalization and matching rules (case-insensitive entityTypes, whole-value allowList, ecosystem aliases), how limit/offset paging interacts with billing (paid tools re-run on every call), and how each flag changes verdicts, decisions or cost. Input schema descriptions now state optional/required, default, allowed values, format/pattern, ranges and an example for every parameter. No behavior, validation, limit or price changes.

## 1.0.2 - 2026-10-17
- Fix: `email_check_syntax` flagged typo-squats of major providers (gmial.com, hotmial.com, ...) as disposable because they appear in the upstream disposable list. They now report only `POSSIBLE_TYPO` with `did_you_mean`. Smoke test covers it.

## 1.0.1 - 2026-10-17
- Every tool description now has BEHAVIOR (read-only/idempotent, network calls, latency, limits) and PARAMETERS (meaning and defaults, incl. limit/offset/minScore/allowFreeProviders) lines. No behavior or name changes.
- GitHub Actions CI (Node 20 and 22): install, build, smoke test.

## 1.0.0 - 2026-10-17
- First release. Bundles four Fairquery tool families into one MCP server (12 tools).
- Free, local: `pii_list_detectors`, `pii_scan_text`, `pii_redact_text`, `email_check_syntax`, `sanctions_list_sources`, `osv_query_packages`, `osv_get_vulnerability` (the two OSV tools call only api.osv.dev).
- Paid, with your own `APIFY_TOKEN`: `pii_guard_documents`, `email_validate_deliverability`, `sanctions_screen_names`, `osv_audit_dependencies`, `trust_screen_lead`.
- Every tool: family prefix, WHAT/WHEN/WHEN NOT/COST/RETURNS/EXAMPLE guide, paged output, named error codes.
- stdio transport, plus Streamable HTTP with `--http`. Dockerfile, glama.json, server.json, smoke and live tests.
