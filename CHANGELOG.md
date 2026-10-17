# Changelog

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
