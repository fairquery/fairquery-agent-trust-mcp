# Changelog

## 1.1.2 - 2026-10-18
- Packaging only (no code, tool, schema, limit or price changes):
  - `gemini-extension.json` at the repo root: install as a Gemini CLI extension with `gemini extensions install https://github.com/fairquery/fairquery-agent-trust-mcp`. It runs `npx -y @fairquery/agent-trust-mcp@1.1.2` and asks for one optional, sensitive setting (your own `APIFY_TOKEN`; leave it empty for the free tools).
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
- Prices: tool COST text updated to the new Fairquery Actor prices (effective 2026-10-17): email $0.00079/email (was $0.002), sanctions $0.003/name + $0.007 per run (was $0.005/name + $0.00005), PII guard $0.0015/doc + $0.0002/finding (was $0.003 + $0.0005), OSV $0.0005/package + $0.0015/vulnerability (was $0.0009 + $0.0028). Worked examples recomputed.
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
