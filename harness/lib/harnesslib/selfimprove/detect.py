"""The detector contract and the detect step (4.0.0, group F0).

Every detector is a module with

    def detect(ctx: DetectContext) -> list[model.Signal]

that reads code and GitHub facts only (no AI, no write, plan 3.4) and knows no specific gap: it
compares what the repo holds with what is covered. DETECTORS maps each SignalKind to its module.
run() calls the selected ones, validates every signal and writes the signals file
(model.SIGNALS_FILE_SCHEMA): a detector that is not built yet (NotImplementedError) is listed under
not_run, never silently dropped.

Binding contract: scratchpad naming-400.md section 8.
"""
from __future__ import annotations

import importlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .config import Settings
from .model import ModelError, Signal, SignalKind

# SignalKind value -> module in harnesslib.selfimprove (owner group in the comment).
DETECTORS: dict[str, str] = {
    SignalKind.COVERAGE.value: "detect_coverage",          # D1
    SignalKind.DEPENDABOT.value: "detect_dependabot",      # D2
    SignalKind.CHECK_ERROR.value: "detect_errors",         # D2
    SignalKind.DEPRECATION.value: "detect_deprecations",   # D2
    SignalKind.FLAKY.value: "flaky",                       # D2
    SignalKind.DRILL.value: "detect_drills",               # R1
    SignalKind.MANUAL.value: "detect_manual",              # C1
    SignalKind.MISSED_SECRET.value: "detect_secrets",      # D2 (4.0.0-beta.4)
}


@dataclass
class DetectContext:
    repo: str                       # owner/name of the repo being scanned
    repo_root: Path                 # a checkout of its default branch
    harness_home: Path              # the pinned harness (HARNESS_HOME)
    settings: Settings
    is_harness_repo: bool = False   # paths.is_central()
    harness_repo: str = ""          # owner/name of the harness repo (new-gate and harness-fix issues go there)
    gh: object = None               # a read-only gh client, or None when GitHub is not read
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    results_dir: Path | None = None # result files of the run that triggered this (workflow_run), if any
    event: dict = field(default_factory=dict)   # the event payload (facts only: numbers, ids, logins)
    notes: list = field(default_factory=list)   # "source: why" for a part of a detector that had no input


class NoInput(Exception):
    """A detector found none of the files it reads: it did not run (SI-6). Said as "not run", never
    as a clean "0 signals"."""


@dataclass
class DetectRun:
    signals: list = field(default_factory=list)
    not_run: list = field(default_factory=list)     # "kind: why"
    failed: list = field(default_factory=list)      # "kind: error" (a detector raised)
    no_input: list = field(default_factory=list)    # "kind: why" (the detector, or a part of it, had nothing to read)
    # 4.0.0-beta.6: the detectors that ran cleanly (every part had its input, every signal valid). Only for these
    # may triage take a missing signal as "the gap is gone" (issues.close_resolved_coverage).
    ran: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"version": 1, "signals": [s.to_dict() for s in self.signals], "not_run": self.not_run + self.failed,
                "no_input": [x[:300] for x in self.no_input], "ran": list(self.ran)}


def run(ctx: DetectContext, only: list[str] | None = None) -> DetectRun:
    out = DetectRun()
    kinds = only or list(DETECTORS)
    for kind in kinds:
        if kind not in DETECTORS:
            raise ValueError(f"unknown detector {kind!r} (one of {', '.join(DETECTORS)})")
        ctx.notes = []
        try:
            mod = importlib.import_module(f"{__package__}.{DETECTORS[kind]}")
            found = mod.detect(ctx)
        except NoInput as exc:
            out.no_input.append(f"{kind}: not run: {exc}")
            continue
        except NotImplementedError as exc:
            out.not_run.append(f"{kind}: not built yet ({exc})")
            continue
        except Exception as exc:  # noqa: BLE001 - one detector failing never hides the others
            out.failed.append(f"{kind}: {type(exc).__name__}: {str(exc)[:200]}")
            continue
        out.no_input += [f"{kind}: part not run: {n}" for n in ctx.notes]
        failed_before = len(out.failed)
        for s in found or []:
            if not isinstance(s, Signal):
                out.failed.append(f"{kind}: returned {type(s).__name__}, not a Signal")
                continue
            try:
                s.validate()
            except ModelError as exc:
                out.failed.append(f"{kind}: invalid signal: {exc}")
                continue
            if s.kind != kind:
                out.failed.append(f"{kind}: returned a signal of kind {s.kind}")
                continue
            out.signals.append(s)
        if not ctx.notes and len(out.failed) == failed_before:
            out.ran.append(kind)
    return out


def write(path: Path, result: DetectRun) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(result.to_dict(), indent=1, sort_keys=True))


def read_ran(path: Path) -> set:
    """The detectors a signals file says ran cleanly (an empty set when it does not say: an older file)."""
    from .model import SIGNALS_FILE_SCHEMA, check_schema
    data = check_schema(json.loads(Path(path).read_text()), SIGNALS_FILE_SCHEMA, "signals file")
    return {str(k) for k in data.get("ran") or []}


def read(path: Path) -> list[Signal]:
    """The signals of a signals file (each validated again: the file came through an artifact)."""
    from .model import SIGNALS_FILE_SCHEMA, check_schema
    data = check_schema(json.loads(Path(path).read_text()), SIGNALS_FILE_SCHEMA, "signals file")
    return [Signal.from_dict(s) for s in data["signals"]]
