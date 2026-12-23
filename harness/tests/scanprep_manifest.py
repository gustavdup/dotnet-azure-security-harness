"""A clean scan-prep manifest (4.0.0-beta.5 FR10-1) for tests that run parse-gitleaks or parse-semgrep:
both are ERROR without one."""
from __future__ import annotations

import json
from pathlib import Path


def clean_manifest(folder: Path) -> Path:
    p = Path(folder) / "scan-prep.json"
    p.write_text(json.dumps({"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [],
                             "blocking_unreadable": [], "range": None, "encoded": {}, "copies": ""}))
    return p
