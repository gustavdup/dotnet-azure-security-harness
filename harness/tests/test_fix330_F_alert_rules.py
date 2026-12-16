"""3.3.0 review, bucket F (part 2): Azure alert rules (M29, I14, M30, I13, D5)."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "harness/azure/results/main.bicep"
ALERTS = ROOT / "harness/azure/alerts/main.bicep"


# --------------------------------------------------------------------------- M29: overlap between runs

def test_every_freshness_cutoff_is_longer_than_the_rule_period():
    """A rule that keeps only rows ingested since its previous run looks back its period plus an
    overlap, never exactly one period (a row between two runs would be in neither)."""
    for f in (RESULTS, ALERTS):
        text = f.read_text()
        overlap = int(re.search(r"var overlapMinutes = (\d+)", text).group(1))
        assert overlap >= 2
        assert "var fresh = 'ingestion_time() > ago(${evaluationFrequencyMinutes + overlapMinutes}m)'" in text
        assert "ingestion_time() > ago(${evaluationFrequencyMinutes}m)" not in text
    text = RESULTS.read_text()
    # The hourly rules that alert once per item or run: their "first seen" cutoff is 60 + overlap.
    assert "first_overdue > ago(${60 + overlapMinutes}m)" in text
    assert "first_seen > ago(${60 + overlapMinutes}m)" in text
    assert not re.search(r"first_\w+ > ago\(1h\)", text)
    for f in (RESULTS, ALERTS):
        assert not re.search(r"ingestion_time\(\) > ago\(\d+m\)", f.read_text())   # no hard-coded window
