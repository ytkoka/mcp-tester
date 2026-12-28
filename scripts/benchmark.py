"""Scan a list of MCP servers with `mcp-tester scan` and count what it finds.

    uv run python scripts/benchmark.py servers.txt --out benchmark-results

servers.txt has one URL per line; blank lines and lines starting with # are skipped. Each server
is scanned in turn with `mcp-tester scan --json`, which only lists definitions: no tool is called,
no active auth check is sent (--active-auth is never passed) and no credential is used. A server
that asks for authentication is skipped and counted as such. One server failing or timing out
does not stop the run.

Writes to --out:
  summary.json, summary.md  totals: servers, failures, findings by severity and category, share of
                            scanned servers with a high finding
  servers.csv               one row per server: status, grade, counts
  findings.csv              one row per finding, with empty `judgment` and `note` columns for a
                            person to fill in (correct / false-positive / undecided). The script
                            does not judge findings.
  raw/NNN.json              each server's full report

Only scan servers you are allowed to scan.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shlex
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
import scanner  # noqa: E402  (only for sanitize_url_for_report)

SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO"]
JUDGMENTS = "correct / false-positive / undecided"
FINDING_COLUMNS = ["server", "server_name", "target_type", "target", "severity", "category_id",
                   "category", "description", "evidence", "judgment", "note"]
SERVER_COLUMNS = ["server", "status", "error", "server_name", "grade", "score",
                  "high", "medium", "low", "info", "tools", "resources", "prompts"]


def read_urls(path: Path) -> list[str]:
    urls = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith(("http://", "https://")):
            raise SystemExit(f"benchmark: not an http(s) URL: {scanner.sanitize_url_for_report(line)}")
        urls.append(line)
    return urls


def classify_error(stderr: str) -> str:
    """auth_required when the server refused for lack of credentials, else connection_failed."""
    return "auth_required" if re.search(r"\bHTTP 40[13]\b", stderr) else "connection_failed"


def scan_one(command: list[str], url: str, timeout: float) -> dict:
    """Run one scan. Returns {status, report?, error?}; never raises for a server's fault."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "report.json"
        # No --active-auth, no --bearer-token-env / --header-env / --oauth-*: definitions only.
        argv = [*command, "scan", "--json", str(out), "--fail-on", "never", "-q", url]
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "error": f"no result in {timeout:g} s"}
        except OSError as e:
            raise SystemExit(f"benchmark: cannot run {shlex.join(command)}: {e}")
        if p.returncode == 0 and out.exists():
            try:
                return {"status": "ok", "report": json.loads(out.read_text(encoding="utf-8"))}
            except json.JSONDecodeError as e:
                return {"status": "connection_failed", "error": f"unreadable report: {e}"}
        err = " ".join(line.strip() for line in p.stderr.splitlines() if line.strip()) or f"exit code {p.returncode}"
        err = err.replace(url, scanner.sanitize_url_for_report(url)).removeprefix("mcp-tester scan: error: ")
        return {"status": classify_error(p.stderr), "error": err}


def server_row(url: str, result: dict) -> dict:
    row = {c: "" for c in SERVER_COLUMNS}
    row.update(server=scanner.sanitize_url_for_report(url), status=result["status"], error=result.get("error", ""))
    rep = result.get("report")
    if rep:
        sev = Counter(f["severity"] for f in rep["poisoning"]["findings"])
        vd = rep["verdict"]
        row.update(server_name=rep["server"].get("name") or "", grade=vd["grade"], score=vd["score"],
                   high=sev["HIGH"], medium=sev["MEDIUM"], low=sev["LOW"], info=sev["INFO"],
                   tools=vd.get("tools_total", ""), resources=vd.get("resources_total", ""),
                   prompts=vd.get("prompts_total", ""))
    return row


def finding_rows(url: str, report: dict) -> list[dict]:
    rows = []
    for f in report["poisoning"]["findings"]:
        rows.append({"server": scanner.sanitize_url_for_report(url), "server_name": report["server"].get("name") or "",
                     "target_type": f.get("target_type") or "", "target": f.get("target") or "",
                     "severity": f["severity"], "category_id": f["category_id"], "category": f["category"],
                     "description": f["description"], "evidence": f.get("evidence") or "",
                     "judgment": "", "note": ""})
    return rows


def aggregate(results: list[tuple[str, dict]]) -> dict:
    status = Counter(r["status"] for _, r in results)
    reports = [r["report"] for _, r in results if r["status"] == "ok"]
    findings = [f for rep in reports for f in rep["poisoning"]["findings"]]
    sev = Counter(f["severity"] for f in findings)
    by_cat: dict[str, Counter] = {}
    for f in findings:
        by_cat.setdefault(f["category_id"], Counter())[f["severity"]] += 1
    with_high = sum(1 for rep in reports if any(f["severity"] == "HIGH" for f in rep["poisoning"]["findings"]))
    return {
        "servers": len(results),
        "scanned": status["ok"],
        "connection_failed": status["connection_failed"],
        "auth_required": status["auth_required"],
        "timeout": status["timeout"],
        "findings": len(findings),
        "by_severity": {s: sev[s] for s in SEVERITIES},
        "by_category": {c: {s: n[s] for s in SEVERITIES} | {"total": sum(n.values())}
                        for c, n in sorted(by_cat.items(), key=lambda kv: -sum(kv[1].values()))},
        "servers_with_high": with_high,
        "servers_with_high_pct": round(100 * with_high / len(reports), 1) if reports else None,
    }


def render_markdown(summary: dict, meta: dict) -> str:
    s = summary
    pct = "n/a" if s["servers_with_high_pct"] is None else f"{s['servers_with_high_pct']}%"
    lines = [
        "# mcp-tester benchmark",
        "",
        f"mcp-tester {meta['mcp_tester_version'] or '?'}, ruleset {meta['ruleset_version'] or '?'}, run {meta['started_at']}",
        "",
        "Findings are unreviewed until findings.csv has been judged.",
        "",
        "| Servers | Scanned | Connection failed | Auth required (skipped) | Timed out |",
        "|---|---|---|---|---|",
        f"| {s['servers']} | {s['scanned']} | {s['connection_failed']} | {s['auth_required']} | {s['timeout']} |",
        "",
        f"Scanned servers with a high finding: {s['servers_with_high']} of {s['scanned']} ({pct})",
        "",
        "| Severity | Findings |",
        "|---|---|",
        *[f"| {k.lower()} | {v} |" for k, v in s["by_severity"].items()],
        "",
        "| Category | High | Medium | Low | Info | Total |",
        "|---|---|---|---|---|---|",
        *[f"| {c} | {n['HIGH']} | {n['MEDIUM']} | {n['LOW']} | {n['INFO']} | {n['total']} |" for c, n in s["by_category"].items()],
    ]
    return "\n".join(lines) + "\n"


def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    # utf-8-sig so spreadsheet apps open non-ASCII evidence correctly.
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("urls", type=Path, help="file with one MCP server URL per line")
    ap.add_argument("--out", type=Path, default=Path("benchmark-results"), help="output directory (default: benchmark-results)")
    ap.add_argument("--timeout", type=float, default=60, help="seconds per server (default: 60)")
    ap.add_argument("--command", default=shlex.join([sys.executable, str(REPO / "main.py")]),
                    help="how to run mcp-tester, e.g. 'mcp-tester' (default: this checkout's main.py)")
    args = ap.parse_args(argv)

    urls = read_urls(args.urls)
    command = shlex.split(args.command)
    (args.out / "raw").mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")

    results: list[tuple[str, dict]] = []
    for i, url in enumerate(urls, 1):
        shown = scanner.sanitize_url_for_report(url)
        print(f"[{i}/{len(urls)}] {shown} ... ", end="", file=sys.stderr, flush=True)
        r = scan_one(command, url, args.timeout)
        results.append((url, r))
        if r["status"] == "ok":
            (args.out / "raw" / f"{i:03d}.json").write_text(json.dumps(r["report"], indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"{r['report']['verdict']['grade']}", file=sys.stderr)
        else:
            print(f"{r['status']}: {r['error']}", file=sys.stderr)

    first = next((r["report"] for _, r in results if r["status"] == "ok"), {})
    meta = {"started_at": started, "mcp_tester_version": first.get("mcp_tester_version"),
            "ruleset_version": first.get("ruleset_version")}
    summary = aggregate(results)
    (args.out / "summary.json").write_text(json.dumps({**meta, **summary}, indent=2), encoding="utf-8")
    md = render_markdown(summary, meta)
    (args.out / "summary.md").write_text(md, encoding="utf-8")
    write_csv(args.out / "servers.csv", SERVER_COLUMNS, [server_row(u, r) for u, r in results])
    write_csv(args.out / "findings.csv", FINDING_COLUMNS,
              [row for u, r in results if r["status"] == "ok" for row in finding_rows(u, r["report"])])
    print(md, end="")
    print(f"\nWrote {args.out}/. Fill in `judgment` ({JUDGMENTS}) in findings.csv.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
