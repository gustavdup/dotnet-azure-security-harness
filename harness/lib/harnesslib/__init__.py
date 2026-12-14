"""Harness library: result-file contract, policy, aggregator, report, notify and estate checks.

Python 3.12. Run as `python -m harnesslib <command>` from the `harness/` folder
(or with `harness/lib/` on PYTHONPATH). See harness/README.md.

The harness version is the one line in harness/VERSION (semver). Every report, verdict,
history record and dashboard shows it. Change it with a CHANGELOG.md entry.
"""
from pathlib import Path

_VERSION_FILE = Path(__file__).resolve().parents[2] / "VERSION"


def harness_version() -> str:
    try:
        return _VERSION_FILE.read_text(encoding="utf-8").strip() or "unknown"
    except OSError:
        return "unknown"


__version__ = harness_version()
