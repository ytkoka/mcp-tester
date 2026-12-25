"""The baseline comparison must find what the browser's pinning finds.

Each case in tests/fixtures/baseline_cases.json has the tools as they were (`before`, or null for
a first scan) and as they are now. scanner.make_baseline() pins `before`; the same pins go into
the browser's localStorage (tests/js_scan.mjs) and both scans must agree, signatures included.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import scanner

HERE = Path(__file__).parent
# Tokens are stored split by "<<>>" so secret scanners don't take them for leaks (see
# test_scanner_parity.py).
CASES = json.loads((HERE / "fixtures" / "baseline_cases.json").read_text().replace("<<>>", ""))


def _baseline(case: dict) -> dict | None:
    if case["before"] is None:
        return None
    b = scanner.make_baseline(case["before"])
    b["scopes"] = case.get("baseline_scopes")
    # What CI would read back from the committed file.
    return scanner.load_baseline(scanner.dump_baseline(b))


@pytest.fixture(scope="module")
def js_results():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    js_cases = [{"tools": c["tools"], "conn": c.get("conn"), "url": c["url"], "baseline": _baseline(c)} for c in CASES]
    out = subprocess.run([node, str(HERE / "js_scan.mjs")], input=json.dumps(js_cases), capture_output=True,
                         text=True, check=True, timeout=60)
    return json.loads(out.stdout)


def _python_result(case: dict) -> dict:
    s = scanner.scan_server(case["tools"], conn=case.get("conn"), baseline=_baseline(case))
    v = scanner.verdict_for(s["findings"])
    findings = []
    for f in s["findings"]:
        guide = scanner.finding_guide(f)
        findings.append({**f, "evidence": scanner.visible_text_plain(f["snippet"]) if f.get("snippet") else None,
                         "recommendation": guide["action"] if guide else None})
    return {"findings": findings, "overall": s["overall"], "grade": s["grade"],
            "verdict": {"n": v["n"], "tone": v["tone"], "title": v["title"], "sub": v["sub"]},
            "pinnedBefore": s["pinnedBefore"], "pinningSummary": scanner.pinning_summary(s),
            "sigs": [scanner._tool_sig(scanner._u16_deep(t)) for t in case["tools"]]}


@pytest.mark.parametrize("index", range(len(CASES)), ids=[c["name"] for c in CASES])
def test_matches_browser(js_results, index):
    py = _python_result(CASES[index])
    js = js_results[index]
    for i, (p, j) in enumerate(zip(py["findings"], js["findings"])):
        assert p == j, f"finding {i} differs"
    assert py == js


def test_cases_exercise_every_pinning_category():
    found = {f["category"] for c in CASES for f in _python_result(c)["findings"]}
    assert scanner.PINNING_CATEGORIES <= found, f"no case triggers {scanner.PINNING_CATEGORIES - found}"


def test_baseline_file_is_ascii_and_stable():
    tools = [{"name": "t", "description": "Hi​\U000e0041", "inputSchema": {"b": 1, "a": 2}}]
    text = scanner.dump_baseline(scanner.make_baseline(tools))
    assert text.isascii() and "\\u200b" in text and "\\udb40\\udc41" in text
    assert text == scanner.dump_baseline(scanner.load_baseline(text))


@pytest.mark.parametrize("text", ['[]', '{"format": 2, "tools": {}}', '{"format": 1}', '{"format": 1, "tools": {}, "scopes": "read"}'])
def test_load_baseline_rejects(text):
    with pytest.raises(ValueError):
        scanner.load_baseline(text)
