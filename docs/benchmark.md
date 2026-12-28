# Measuring detection on real servers

`scripts/benchmark.py` scans a list of MCP servers with `mcp-tester scan` and counts the findings, so the rules' precision can be measured rather than guessed.

```bash
uv run python scripts/benchmark.py servers.txt --out benchmark-results
```

`servers.txt` holds one URL per line (`#` starts a comment). Options: `--timeout` (seconds per server, default 60) and `--command` (how to run mcp-tester; default is this checkout's `main.py`, so `--command mcp-tester` uses the installed one).

## What it sends

Only what listing the definitions needs: `tools/list`, `resources/list` and `prompts/list`. It never passes `--active-auth`, calls no tool and uses no credential. A server that answers HTTP 401 or 403 is skipped and counted as "auth required". One server failing or timing out doesn't stop the run. Scan only servers you are allowed to scan.

## Output

| File | Contents |
|---|---|
| `summary.md`, `summary.json` | Servers, scanned, connection failures, auth required, timeouts; findings by severity and by category; share of scanned servers with a high finding |
| `servers.csv` | One row per server: status, error, grade, counts |
| `findings.csv` | One row per finding, with empty `judgment` and `note` columns |
| `raw/NNN.json` | Each server's full JSON report |

URLs are written with credentials in the query string masked.

## Judging the findings

Fill in `judgment` in `findings.csv` with `correct`, `false-positive` or `undecided`. The script doesn't judge findings, and its totals count every finding as reported. Publish only numbers from a run whose CSV has been reviewed.
