"""scanner.py must find exactly what the browser finds: both run on tests/fixtures/scan_cases.json.

The browser side runs the scan code from static/index.html under Node (tests/js_scan.mjs).
Skipped when Node is not installed.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import scanner

HERE = Path(__file__).parent
# Fake credentials are stored split by "<<>>" so that secret scanners (GitHub push protection)
# don't take the fixture for a leak; the marker is removed before the cases are used.
CASES = json.loads((HERE / "fixtures" / "scan_cases.json").read_text().replace("<<>>", ""))


@pytest.fixture(scope="module")
def js_results():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    out = subprocess.run([node, str(HERE / "js_scan.mjs")], input=json.dumps(CASES), capture_output=True,
                         text=True, check=True, timeout=60)
    return json.loads(out.stdout)


def _python_result(case: dict) -> dict:
    s = scanner.scan_definitions(case.get("tools", []), case.get("resources", []), case.get("prompts", []), case.get("conn"))
    v = scanner.verdict_for(s["findings"])
    findings = []
    for f in s["findings"]:
        guide = scanner.finding_guide(f)
        findings.append({**f, "evidence": scanner.visible_text_plain(f["snippet"]) if f.get("snippet") else None,
                         "recommendation": guide["action"] if guide else None})
    return {"findings": findings, "overall": s["overall"], "grade": s["grade"],
            "verdict": {"n": v["n"], "tone": v["tone"], "title": v["title"], "sub": v["sub"]}}


@pytest.mark.parametrize("index", range(len(CASES)), ids=[c["name"] for c in CASES])
def test_matches_browser(js_results, index):
    py = _python_result(CASES[index])
    js = js_results[index]
    # Compare finding by finding first, so a failure names the rule that drifted.
    for i, (p, j) in enumerate(zip(py["findings"], js["findings"])):
        assert p == j, f"finding {i} differs"
    assert len(py["findings"]) == len(js["findings"])
    assert py == js


def test_cases_exercise_every_category():
    found = {f["category"] for c in CASES for f in _python_result(c)["findings"]}
    expected = {"hidden-unicode", "prompt-injection", "exfiltration", "hidden-content", "encoded-blob",
                "authority-language", "tool-shadowing", "auth", "secret-exposure", "credential-request",
                "context-request", "injection-surface"}
    assert expected <= found, f"no case triggers {expected - found}"
