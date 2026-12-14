"""The result-file contract (harness/README.md section 2).

Every check writes one small KEY=VALUE file. It is the only thing the aggregator trusts.

- `start()` writes STATUS=INFRA REASON=check_started before any work.
- `finish()` overwrites it once at the end. PASS is refused unless PASSED == TOTAL and TOTAL > 0.
- A run labelled PROBE (a test-only override) can never be PASS.
- NOT_CONFIGURED is not a status. A disabled or unconfigured optional check writes
  STATUS=NOT_RUN REASON=not_configured (see BUILD-NOTES, deviations).

Findings sidecar (display only). A check may also write `<findings dir>/<CHECK_ID>.json`: a JSON
list of `{"file", "line", "message"}` (file and line may be null). It is kept outside the results
folder and never decides an outcome. The scan jobs use it for file and line annotations, and the
verdict report lists it under each check that did not pass. A missing or unreadable sidecar is
simply ignored.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

STATUSES = ("PASS", "FAIL", "INFRA", "NOT_RUN", "SKIPPED")
NOT_CONFIGURED = "not_configured"
KEY_ORDER = (
    "CHECK_ID", "STATUS", "REASON", "PASSED", "TOTAL", "NEW_FINDINGS", "BACKLOG_FINDINGS",
    "RUN_ID", "COMMIT", "LABEL", "DETAIL",
)
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SAFE = re.compile(r"[\r\n]+")


class ContractError(ValueError):
    """A result file is malformed, or a caller tried to break the contract."""


@dataclass
class Result:
    check_id: str
    status: str = "INFRA"
    reason: str = "check_started"
    passed: int = 0
    total: int = 0
    new_findings: int = 0
    backlog_findings: int = 0
    run_id: str = ""
    commit: str = ""
    label: str = ""
    detail: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def not_configured(self) -> bool:
        return self.status == "NOT_RUN" and self.reason == NOT_CONFIGURED

    def as_lines(self) -> str:
        kv = {
            "CHECK_ID": self.check_id, "STATUS": self.status, "REASON": self.reason,
            "PASSED": self.passed, "TOTAL": self.total, "NEW_FINDINGS": self.new_findings,
            "BACKLOG_FINDINGS": self.backlog_findings, "RUN_ID": self.run_id, "COMMIT": self.commit,
            "LABEL": self.label, "DETAIL": self.detail,
        }
        kv.update(self.extra)
        return "".join(f"{k}={_SAFE.sub(' ', str(v))}\n" for k, v in kv.items())


def env_run_id() -> str:
    rid, att = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    return f"{rid}-{att}" if rid else "local"


def env_commit() -> str:
    return os.environ.get("GITHUB_SHA", "")


def env_label() -> str:
    return "PROBE" if os.environ.get("HARNESS_PROBE", "").lower() in ("1", "true", "yes") else ""


def _check_id(check_id: str) -> str:
    if not _ID.match(check_id or ""):
        raise ContractError(f"invalid check id {check_id!r}")
    return check_id


def path_for(results_dir: Path, check_id: str) -> Path:
    return Path(results_dir) / f"{_check_id(check_id)}.result"


def write(path: Path, r: Result) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(r.as_lines(), encoding="utf-8")
    tmp.replace(path)
    return path


def start(results_dir: Path, check_id: str) -> Path:
    """Write INFRA check_started. Call before any work."""
    r = Result(check_id=_check_id(check_id), run_id=env_run_id(), commit=env_commit(), label=env_label())
    return write(path_for(results_dir, check_id), r)


def finish(
    results_dir: Path,
    check_id: str,
    status: str,
    reason: str,
    passed: int = 0,
    total: int = 0,
    new_findings: int = 0,
    backlog_findings: int = 0,
    detail: str = "",
    **extra,
) -> Result:
    """Overwrite the result once at the end, enforcing the PASS rules."""
    if status not in STATUSES:
        raise ContractError(f"unknown status {status!r}")
    passed, total = int(passed), int(total)
    label = env_label()
    if status == "PASS":
        if total <= 0:
            status, reason = "FAIL", "pass_refused_total_zero"
        elif passed != total:
            status, reason = "FAIL", f"pass_refused_{passed}_of_{total}"
        elif label == "PROBE":
            status, reason = "INFRA", "probe_run_never_passes"
    r = Result(
        check_id=_check_id(check_id), status=status, reason=reason or "", passed=passed, total=total,
        new_findings=int(new_findings), backlog_findings=int(backlog_findings), run_id=env_run_id(),
        commit=env_commit(), label=label, detail=detail, extra={k.upper(): v for k, v in extra.items()},
    )
    write(path_for(results_dir, check_id), r)
    return r


def not_configured(results_dir: Path, check_id: str, detail: str = "") -> Result:
    return finish(results_dir, check_id, "NOT_RUN", NOT_CONFIGURED, detail=detail)


def parse(text: str, source: str = "<text>") -> Result:
    kv: dict[str, str] = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ContractError(f"{source}:{n}: not KEY=VALUE")
        k, v = line.split("=", 1)
        kv[k.strip().upper()] = v.split(" #", 1)[0].strip() if k.strip().upper() == "STATUS" else v.strip()
    if "CHECK_ID" not in kv or "STATUS" not in kv:
        raise ContractError(f"{source}: CHECK_ID and STATUS are required")
    if kv["STATUS"] not in STATUSES:
        raise ContractError(f"{source}: unknown STATUS {kv['STATUS']!r}")

    def num(key: str) -> int:
        try:
            return int(kv.get(key, "0") or 0)
        except ValueError as exc:
            raise ContractError(f"{source}: {key} is not a number") from exc

    known = set(KEY_ORDER)
    return Result(
        check_id=_check_id(kv["CHECK_ID"]), status=kv["STATUS"], reason=kv.get("REASON", ""),
        passed=num("PASSED"), total=num("TOTAL"), new_findings=num("NEW_FINDINGS"),
        backlog_findings=num("BACKLOG_FINDINGS"), run_id=kv.get("RUN_ID", ""), commit=kv.get("COMMIT", ""),
        label=kv.get("LABEL", ""), detail=kv.get("DETAIL", ""),
        extra={k: v for k, v in kv.items() if k not in known},
    )


def read(path: Path) -> Result:
    return parse(Path(path).read_text(encoding="utf-8"), str(path))


def read_dir(results_dir: Path) -> tuple[dict[str, Result], list[str]]:
    """All *.result files under a folder (recursively). Returns (by check id, errors)."""
    out: dict[str, Result] = {}
    errors: list[str] = []
    for p in sorted(Path(results_dir).rglob("*.result")):
        try:
            r = read(p)
        except (ContractError, OSError, UnicodeDecodeError) as exc:
            errors.append(str(exc))
            continue
        if r.check_id in out:
            errors.append(f"duplicate result for {r.check_id} ({p})")
            continue
        out[r.check_id] = r
    return out, errors


# --------------------------------------------------------------------------- findings sidecar

MAX_FINDINGS = 200


def findings_path(findings_dir: Path, check_id: str) -> Path:
    return Path(findings_dir) / f"{_check_id(check_id)}.json"


def write_findings(findings_dir: Path, check_id: str, findings: list[dict]) -> Path | None:
    """Write the display-only findings list for one check. An empty list removes the file."""
    path = findings_path(findings_dir, check_id)
    if not findings:
        path.unlink(missing_ok=True)
        return None
    clean = []
    for f in findings[:MAX_FINDINGS]:
        line = f.get("line")
        try:
            line = int(line) if line not in (None, "") else None
        except (TypeError, ValueError):
            line = None
        clean.append({"file": str(f["file"]) if f.get("file") else None, "line": line,
                      "message": _SAFE.sub(" ", str(f.get("message") or ""))[:300]})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(clean, indent=1), encoding="utf-8")
    return path


def read_findings(findings_dir: Path | None, check_id: str) -> list[dict]:
    """The findings list for one check, or [] if there is none or it cannot be read."""
    if not findings_dir or not Path(findings_dir).is_dir():
        return []
    for p in sorted(Path(findings_dir).rglob(f"{_check_id(check_id)}.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return []
        return [f for f in data if isinstance(f, dict)] if isinstance(data, list) else []
    return []
