"""scripts/benchmark.py without network access: the scan command is replaced by a stub."""

import csv
import importlib.util
import json
import shlex
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("benchmark", ROOT / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


def _report(name, severities):
    return {"mcp_tester_version": "0", "ruleset_version": "r", "server": {"name": name},
            "verdict": {"grade": "B", "score": 90, "tools_total": 1, "resources_total": 0, "prompts_total": 0},
            "poisoning": {"findings": [{"severity": s, "category_id": c, "category": c, "description": "d",
                                        "target_type": "tool", "target": "t", "evidence": "e"} for s, c in severities]}}


# Stands in for `mcp-tester`: behaves by the URL's port.
STUB = r'''
import json, sys, time
args = sys.argv[1:]
out, url = args[args.index("--json") + 1], args[-1]
assert "--active-auth" not in args and not any(a.startswith(("--bearer", "--header", "--oauth")) for a in args)
if ":1/" in url:
    json.dump(REPORT, open(out, "w"))
elif ":2/" in url:
    print("mcp-tester scan: error: could not connect:\n  • Streamable HTTP: HTTP 401 Unauthorized (check the credentials)", file=sys.stderr); sys.exit(2)
elif ":3/" in url:
    time.sleep(10)
else:
    print("mcp-tester scan: error: All connection attempts failed", file=sys.stderr); sys.exit(2)
'''


def test_run_counts_and_writes_csv(tmp_path):
    stub = tmp_path / "stub.py"
    stub.write_text("REPORT = " + repr(_report("s", [("HIGH", "prompt-injection"), ("INFO", "injection-surface")])) + STUB)
    urls = tmp_path / "urls.txt"
    urls.write_text("# comment\nhttp://h:1/mcp?token=SECRET\n\nhttp://h:2/mcp\nhttp://h:3/mcp\nhttp://h:4/mcp\n")
    out = tmp_path / "out"
    assert benchmark.main([str(urls), "--out", str(out), "--timeout", "2",
                           "--command", shlex.join([sys.executable, str(stub)])]) == 0

    s = json.loads((out / "summary.json").read_text())
    assert (s["servers"], s["scanned"], s["auth_required"], s["timeout"], s["connection_failed"]) == (4, 1, 1, 1, 1)
    assert s["by_severity"] == {"HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 1}
    assert s["servers_with_high"] == 1 and s["servers_with_high_pct"] == 100.0
    assert s["by_category"]["prompt-injection"]["total"] == 1

    with (out / "findings.csv").open(encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 2 and all(r["judgment"] == "" and r["note"] == "" for r in rows)
    with (out / "servers.csv").open(encoding="utf-8-sig") as f:
        status = [r["status"] for r in csv.DictReader(f)]
    assert status == ["ok", "auth_required", "timeout", "connection_failed"]
    assert not any("SECRET" in p.read_text(encoding="utf-8-sig") for p in out.rglob("*") if p.is_file())


def test_no_server_scanned():
    s = benchmark.aggregate([("http://h/", {"status": "timeout", "error": "x"})])
    assert s["scanned"] == 0 and s["servers_with_high_pct"] is None


def test_classify_error():
    assert benchmark.classify_error("• SSE: HTTP 403 Forbidden") == "auth_required"
    assert benchmark.classify_error("Name or service not known (port 4010)") == "connection_failed"
