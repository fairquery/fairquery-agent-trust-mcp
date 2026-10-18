# Security

## Cost and secret model
- **Free tools run only on your machine.** They never call Apify, any Fairquery-owned endpoint, or use any Fairquery secret.
  - `pii_*` (list, scan, redact, restore; not the paid `pii_guard_documents`), `email_check_syntax` and `sanctions_list_sources` make **no network requests at all**.
  - `osv_query_packages` and `osv_get_vulnerability` call **only `https://api.osv.dev`** (Google's public OSV API).
- **Paid tools** (`pii_guard_documents`, `email_validate_deliverability`, `sanctions_screen_names`, `osv_audit_dependencies`, `trust_screen_lead`) call public Fairquery Apify Actors using **your own** `APIFY_TOKEN`. Runs are billed to your Apify account. The token is read from the environment when a paid tool is called. It is never logged, returned, or included in error messages (it is scrubbed from upstream error text).
- The repository and package contain **no tokens, keys or credentials**.

## Hardening
- **Outbound fetch (free tools):** the code allows only a fixed HTTPS host (`api.osv.dev`). No free tool fetches a URL you supply, so SSRF to private, reserved or link-local addresses is not possible. Redirects are refused (`redirect: "error"`). Requests time out after 20 s and responses are capped at 5 MB.
- **Input limits:** each PII document is capped at 200,000 chars, at most 50 documents and 500,000 chars per call. Emails: 320 chars each, 10,000 per call. OSV: 200 packages and 25 IDs per call, with IDs restricted to `[A-Za-z0-9._:-]`. Zod schemas enforce these limits before any processing.
- **Regex safety:** detectors use bounded quantifiers and run only on capped input. The live test includes adversarial ReDoS probes at the size cap; all finish in about 2 s or less.
- **No shell exec, no file writes, no dynamic code.** The server only reads env vars and stdin, and writes to stdout/stderr.
- **HTTP mode** (`--http`) binds to `127.0.0.1` by default, accepts only `POST /mcp`, and caps request bodies at 5 MB.
- **Dependencies:** three runtime deps (`@modelcontextprotocol/sdk`, `zod`, `libphonenumber-js`). Lockfile committed, `npm audit` clean at release, and the Docker build uses `npm ci --ignore-scripts`.

## Supported versions
| Version | Supported |
| --- | --- |
| Latest npm release of `@fairquery/agent-trust-mcp` (currently 1.1.x) | Yes |
| Older releases | No. Please upgrade first |

## Reporting a vulnerability
Please **do not open a public issue** for security problems.
- Email **info@getfairquery.com** with a description, the affected version, reproduction steps and the impact. Or
- Use **Report a vulnerability** on this repository's **Security** tab (GitHub private vulnerability reporting).

Response targets: acknowledgement within **3 business days**, initial assessment within **7 days**, and a fix or mitigation for critical issues within **30 days**, with coordinated disclosure and credit if you want it.

Full data-handling details for all Fairquery tools: https://getfairquery.com/security/
