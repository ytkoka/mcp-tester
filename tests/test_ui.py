"""static/index.html leaves every check to scanner.py (through /api/scan and friends)."""

import re
from pathlib import Path

import pytest

import scanner

HTML = (Path(__file__).parent.parent / "static" / "index.html").read_text()

# The browser's own scan, removed when the UI switched to scanner.py: none of it may come back,
# or the UI and CI could disagree again.
REMOVED = ["_scanTextForPoisoning", "_scanSecrets", "_scanSchemaParams", "_heuristicFindings", "checkRugPull",
           "checkScopeGrowth", "scanConnectionSecurity", "scanToolPoisoning", "scanWithoutPinning", "_scanReturnedText",
           "verdictFor", "scoreServer", "buildReportData", "renderReportSarif", "POISON_PATTERNS", "SECRET_PATTERNS",
           "_sha256Hex"]


@pytest.mark.parametrize("name", REMOVED)
def test_no_scan_code_in_the_page(name):
    assert not re.search(rf"\b{name}\b", HTML)


def test_category_count_matches_the_scanner():
    assert f"const HEURISTIC_CATEGORY_COUNT = {scanner.HEURISTIC_CATEGORY_COUNT};" in HTML
