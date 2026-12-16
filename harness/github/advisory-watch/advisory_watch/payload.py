"""The shared harness alert payload, and a standard-library validator for it.

The same contract is published as JSON Schema in alert-payload.schema.json so
other harness checks can validate against it without this code.
"""
from __future__ import annotations

import os
import re

from .models import CONFIDENCES, SEVERITIES, STATUSES

SCHEMA_VERSION = "2.0"  # 3.3.0: the status that could not run is ERROR (breaking)

FIELDS = {
    "schema_version": str,
    "check_id": str,
    "source": str,
    "severity": str,
    "status": str,
    "confidence": str,
    "title": str,
    "summary": str,
    "component_id": (str, type(None)),
    "advisory_id": (str, type(None)),
    "url": (str, type(None)),
    "run_url": (str, type(None)),
    "dedup_key": str,
    "page": bool,
    "timestamp": str,
}

_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")


class PayloadError(ValueError):
    pass


def run_url_from_env() -> str | None:
    server, repo, run_id = (os.environ.get(k) for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    if server and repo and run_id:
        return f"{server}/{repo}/actions/runs/{run_id}"
    return None


def validate(p: dict) -> None:
    """Raise PayloadError unless p matches the contract exactly."""
    if not isinstance(p, dict):
        raise PayloadError("payload must be an object")
    missing = set(FIELDS) - set(p)
    extra = set(p) - set(FIELDS)
    if missing:
        raise PayloadError(f"missing fields: {sorted(missing)}")
    if extra:
        raise PayloadError(f"unexpected fields: {sorted(extra)}")
    for key, typ in FIELDS.items():
        if not isinstance(p[key], typ):
            raise PayloadError(f"{key} has the wrong type ({type(p[key]).__name__})")
    if p["schema_version"] != SCHEMA_VERSION:
        raise PayloadError(f"schema_version must be {SCHEMA_VERSION}")
    if p["severity"] not in SEVERITIES:
        raise PayloadError(f"severity must be one of {SEVERITIES}")
    if p["status"] not in STATUSES:
        raise PayloadError(f"status must be one of {STATUSES}")
    if p["confidence"] not in CONFIDENCES:
        raise PayloadError(f"confidence must be one of {CONFIDENCES}")
    if not _TS.match(p["timestamp"]):
        raise PayloadError("timestamp must be ISO 8601 UTC ending in Z")
    if not p["check_id"] or not p["dedup_key"] or not p["title"]:
        raise PayloadError("check_id, dedup_key and title must not be empty")
    if p["page"] and p["confidence"] != "high":
        raise PayloadError("a low-confidence payload must never page")
    if p["page"] and p["status"] != "FAIL":
        raise PayloadError("only FAIL payloads may page")


def make(**fields) -> dict:
    p = {k: fields.get(k) for k in FIELDS}
    p["schema_version"] = SCHEMA_VERSION
    validate(p)
    return p
