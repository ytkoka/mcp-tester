# Command-line scan (CI)

← [Back to README](../README.md)

`mcp-tester scan` runs the security scan without the web UI, so a CI job can check an MCP server on every change and fail the build when it finds something.

```bash
mcp-tester scan https://mcp.example.com/mcp --sarif results.sarif --markdown report.md
```

It connects, lists tools, resources and prompts, runs the same heuristic checks as the **Scan Server** button, prints a summary on stderr and exits:

| Exit code | Meaning |
|-----------|---------|
| `0` | No finding at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | The scan could not run: server unreachable, missing credential, bad arguments |

A separate code for errors lets a pipeline tell "the server is down" from "the server failed the scan".

## Options

| Option | Default | |
|--------|---------|--|
| `--transport auto\|streamable_http\|sse` | `auto` | Streamable HTTP first, then SSE |
| `--fail-on high\|medium\|low\|never` | `high` | Lowest severity that fails the run. Info findings never fail. `never` always exits 0 after a successful scan |
| `--json FILE` | | JSON report, same format as the UI's **Report (JSON)** export |
| `--sarif FILE` | | SARIF 2.1.0 |
| `--sarif-file PATH` | the `--baseline` file | A repository file to attach every SARIF result to (see below) |
| `--markdown FILE` | | Markdown report |
| `--active-auth` | off | Also run the [active auth checks](../README.md#active-auth-checks-on-demand) |
| `--baseline FILE` | | Compare with a baseline file: rug pulls, new tools, wider annotations, new token scopes (see below) |
| `--update-baseline` | | Write the server's current state to `--baseline`, accepting every change |
| `-q`, `--quiet` | | No summary on stderr |

Use `-` as a file name to write to stdout.

### Authentication

Credentials are read from environment variables, never from arguments, so they stay out of process lists and CI logs. Use one method:

| Option | Sends |
|--------|-------|
| `--bearer-token-env VAR` | `Authorization: Bearer $VAR` |
| `--header-env NAME=VAR` | `NAME: $VAR` (e.g. `X-API-Key=MCP_API_KEY`) |
| `--oauth-token-url URL --oauth-client-id ID --oauth-client-secret-env VAR [--oauth-scope S]` | A token from the OAuth client-credentials grant |

SSO (browser login) is not available on the command line.

## What the CLI checks, and what it doesn't yet

Checked, with the same rules as the UI: tool, resource and prompt definitions (hidden Unicode, prompt injection, exfiltration hints, hidden content, encoded blobs, authority language, secrets, credential and context requests, injection-prone parameters, duplicate tool names) and auth & transport (plain HTTP, JWT `alg`, expiry, lifetime and broad scopes). With `--active-auth`, the active auth checks as well; their findings count toward `--fail-on`, although they are not part of the score.

With `--baseline`, the same comparison the UI makes against its pinned definitions: see [Baseline](#baseline).

Not checked yet:

- **Returned content.** The CLI does not call tools, read resources or get prompts. Its reports mark this as `scan_coverage.returned_content.not_checked: true`.
- **Deep scan** with the Claude API.

Reports carry `ruleset_version`: results can change when the rules do, so pin the mcp-tester version in CI and update it deliberately.

## Baseline

The UI pins each server's tool definitions in the browser and flags what changed on the next scan. In CI the pins live in a baseline file that you commit next to your code, so a change to the server's tools shows up as a failing check, and accepting it shows up as a diff in a pull request.

```bash
# Once: record the server as it is now, review the file, commit it.
mcp-tester scan https://mcp.example.com/mcp --baseline mcp-baseline.json --update-baseline --fail-on never

# In CI: compare.
mcp-tester scan https://mcp.example.com/mcp --baseline mcp-baseline.json
```

| Finding | Severity | When |
|---------|----------|------|
| Rug Pull | high | A tool's description or input schema differs from the baseline. The finding says whether the change adds capabilities (delete, send, execute, …) or parameters |
| New Tool | medium if it can delete, write, send, execute, pay or administer; low otherwise | A tool the baseline doesn't have |
| Capability Growth | medium | Same definition, wider annotations: no longer `readOnlyHint`, now `destructiveHint`, or no longer `openWorldHint: false` |
| Token Scope Growth | high if a new scope is broad (`admin`, `*`, …), medium otherwise | The token carries scopes the baseline doesn't list (from a JWT's `scope` / `scp`, or the scope an OAuth client-credentials token was issued with) |
| Removed Tool | info | A tool in the baseline is no longer listed |

With the default `--fail-on high`, a changed definition or a broad new scope fails the run; use `--fail-on medium` to fail on new tools too. Rules match the UI's, so the same change is flagged the same way in both.

**Accepting a change.** Run with `--update-baseline`: the differences are still listed (marked "accepted into the baseline") but don't fail the run, and the file is rewritten with the current definitions. Other findings still count toward `--fail-on`, so add `--fail-on never` to record a server that has them. Accepting only says the change was expected: read the diff of the file before committing it, as you would review the definition from scratch.

**The file** holds, per tool, a SHA-256 signature of the description and input schema, the description, schema and annotations, and the token's scopes (`null` when the token has none the scan can read). Keys are sorted and the file is ASCII: invisible characters, such as Unicode Tag characters used to smuggle hidden text, appear as `\u` escapes in a diff instead of disappearing. Without `--update-baseline` the file is only read; a missing file is an error (exit `2`), so a mistyped path can't silently skip the comparison.

The baseline belongs to the server, not to a URL: the same file can check staging and production if they should expose the same tools.

## SARIF and GitHub code scanning

Findings have logical locations (`<server URL>#tool/<name>`) because there is no source file to point at. GitHub code scanning shows results only when they have a file location, so every result is attached to line 1 of a repository file: the `--baseline` file by default, or the file you pass with `--sarif-file` (for example `.mcp.json` or the server's source file). Each result also carries a `partialFingerprints` entry built from the category and target, so the same finding stays one alert across runs.

## Example: GitHub Actions

```yaml
name: mcp-security
on: [pull_request]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install remote-mcp-server-tester==<version>
      - name: Scan the staging server
        env:
          MCP_TOKEN: ${{ secrets.STAGING_MCP_TOKEN }}
        run: |
          mcp-tester scan https://staging.example.com/mcp \
            --bearer-token-env MCP_TOKEN \
            --baseline mcp-baseline.json \
            --sarif mcp.sarif --markdown mcp-report.md
      - if: always()
        run: cat mcp-report.md >> "$GITHUB_STEP_SUMMARY"
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: mcp.sarif }
```

- Pull requests from forks get no secrets. Do not switch to `pull_request_target` to get them: that runs with your secrets while the job may start code from the pull request.
- Code scanning in a private repository needs GitHub Advanced Security. Without it, drop the upload step and keep the step summary.
- To scan a server built in the same job, start it in the background first and scan `http://127.0.0.1:<port>/mcp`. The CLI allows private and loopback addresses unless `MCP_TESTER_BLOCK_PRIVATE_IPS` is set.

## The scan code lives in `scanner.py`

The CLI and the web UI both use `scanner.py`, so a rule changed there applies to both. The UI sends what it shows to the server (`/api/scan`, `/api/verdict`, `/api/report`), and tool results, resource contents and prompt messages are checked with the call that returns them; the browser only keeps the pins.

`tests/test_scanner_golden.py` checks `scanner.py` against `tests/fixtures/browser_golden.json`: the results of the browser's JavaScript scan, which `scanner.py` was ported from, frozen when the UI switched over. When you change a rule on purpose, update the expected results for the cases it affects.
