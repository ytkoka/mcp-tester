# Export report

← [Back to README](../README.md)

After connecting, the **Server Info** card's top-right corner shows **📄 Markdown** and **🧾 JSON** (next to the Copy buttons from [Copy tool definitions](browsing.md#copy-tool-definitions)). Both generate a self-contained snapshot of everything currently on screen for the connected server — server info, timing, Token Summary, LLM Readiness Score breakdown, and Tool Poisoning Risk findings (heuristic, plus Deep scan findings if you ran one).

Generation happens entirely in the browser (no server round-trip) and downloads immediately as a file named `mcp-report-<server-name>-<YYYYMMDD>.md` / `.json`.

## What's redacted

Reports are meant to be shared, so secrets are stripped before anything is written out:

- Query-string parameters in the server URL whose name looks secret-shaped (`key`, `token`, `secret`, `apiKey`, `password`, `auth`, `credential`, …) have their value replaced with `***`.
- Authentication is shown only as a method name (e.g. "Bearer Token", "SSO (PKCE)") — the actual token, API key, or header value is never included.

## Disclaimer

Every report ends with a fixed disclaimer (Markdown: a `## Disclaimer` section; JSON: a top-level `disclaimer` field) noting that the report is a single point-in-time snapshot, that the security checks are heuristic (not a professional audit), and that the LLM Readiness Score is this tool's own heuristic, not an absolute judgment. It cannot be removed from the UI.

> **Note:** Compare Mode reports (two servers side by side) aren't supported yet — export works from a single connected server.
