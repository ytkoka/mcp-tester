# Export report

← [Back to README](../README.md)

After a scan, the result tab bar (to the right of the Security / Tools / Quality & Cost / Server & Protocol tabs) has three export buttons:

- **Report (Markdown)** and **Report (JSON)**: a self-contained snapshot of the scan. They open with the security verdict (grade, verdict, High / Medium / Low counts, tools with findings) and the scan coverage (heuristic checks, rug-pull status, auth & transport, deep scan). Then come the findings grouped by severity, each with its evidence and what to do. Server info, timing, Token Summary and the LLM Readiness breakdown follow.
- **SARIF**: the findings as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), for tools that read static-analysis results. There is one rule per finding category, and each rule carries what the finding means and what to do. Severity maps to `error` (high), `warning` (medium) and `note` (low / info). Findings have logical locations only (`<server URL>#tool/<name>`, `#resource/<name>`, `#prompt/<name>`, or the server itself for auth & transport findings), since there is no source file to point at. Viewers that need a file location, such as GitHub code scanning, may not display them; the [command-line scan](cli.md#sarif-and-github-code-scanning) can attach results to a repository file for that.

Evidence is the matched text from the definition or returned content. Invisible characters are spelled out (`[U+200B]`, and Unicode Tag runs as `[hidden text: …]`), so the evidence survives copy and paste.

The report is built by mcp-tester's own server from what is on screen, with the same code as `mcp-tester scan` (`scanner.py`): the definitions are scanned again with the pins in your browser (exporting pins nothing), together with the returned content you checked, the active auth checks and the deep scan. Nothing is sent to a third party. It downloads as a file named `mcp-report-<server-name>-<YYYYMMDD>.md` / `.json` / `.sarif`. The JSON report's `report_format_version` is `1.3`, and `ruleset_version` names the version of the detection rules. Version 1.1 added `verdict`, `scan_coverage`, and `evidence` / `recommendation` on each finding. Version 1.2 adds, on each finding, `target_type` (`tool`, `resource`, `prompt`, `connection`, or for content a call returned `tool-result`, `resource-content`, `prompt-content`), `target` (the name), and `scored` (returned-content findings are not counted in the score); and `scan_coverage.definitions` / `scan_coverage.returned_content` with how many items of each kind were checked. Version 1.3 adds `scan_coverage.auth_checks`: when the active auth checks were run, it lists each check (`label`, `sent`, `status`, `outcome`, `expected`, `verdict`), and their findings have category `auth-probe` and `scored: false`; the Markdown report adds the same table. In SARIF, returned-content findings have their own rules (`mcp-tester/returned-content-<category>`), and locations are `<server URL>#<target_type>/<name>`.

## What's redacted

Reports are meant to be shared, so secrets are stripped before anything is written out:

- Query-string parameters in the server URL whose name looks secret-shaped (`key`, `token`, `secret`, `apiKey`, `password`, `auth`, `credential`, …) have their value replaced with `***`.
- Authentication is shown only as a method name (e.g. "Bearer Token", "SSO (PKCE)") — the actual token, API key, or header value is never included.
- A credential the scan found in a definition or in returned content (category `secret-exposure`) is masked in every finding's evidence (`sk-a…A0 (48 chars)`, a private key as its BEGIN line only), and so is any other secret in the text around another finding. The full value is never written out.

## Disclaimer

Every report ends with a fixed disclaimer (Markdown: a `## Disclaimer` section; JSON: a top-level `disclaimer` field) noting that the report is a single point-in-time snapshot, that the security checks are heuristic (not a professional audit), and that the LLM Readiness Score is this tool's own heuristic, not an absolute judgment. It cannot be removed from the UI.

> **Note:** Compare Mode results can't be exported yet. Export works from a single scanned server.
