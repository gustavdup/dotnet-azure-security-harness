"""The result-file contract (harness/README.md#reading-the-results).

Every check writes one small KEY=VALUE file. It is the only thing the aggregator trusts.

- `start()` writes STATUS=ERROR REASON=check_started before any work.
- `finish()` overwrites it once at the end. PASS is refused unless PASSED == TOTAL and TOTAL > 0.
- A run labelled PROBE (a test-only override) can never be PASS.
- NOT_CONFIGURED is not a status. A disabled or unconfigured optional check writes
  STATUS=NOT_RUN REASON=not_configured (see BUILD-NOTES, deviations).

Findings sidecar (display only). A check may also write `<findings dir>/<CHECK_ID>.json`: a JSON
list of `{"file", "line", "message"}` (file and line may be null), plus optional keys for the pull
request comment (EXTRA_KEYS: rule id, test name, a redacted assertion, package and advisory). It is kept outside the results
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

STATUSES = ("PASS", "FAIL", "ERROR", "BASELINE", "NOT_RUN", "SKIPPED")
# What every report, comment, card and dashboard shows for ERROR (3.3.0: one word, stored and shown).
ERROR_TEXT = "ERROR: could not run, not a pass"
# BASELINE (3.3.0, review A1): a first run recorded what exists today and compared nothing. Quiet (no
# Teams post, the nightly stays green), shown as "baseline recorded", never a pass for what it
# recorded, and never over a FAIL or an ERROR. Only these checks may record one, and only with
# these reasons; anything else claiming BASELINE blocks (aggregate._classify).
BASELINE_TEXT = "baseline recorded"
# 3.4.0: GH-ORG records the organisation inventory on its first run; the estate watch absorbs its
# first run like the repo watch.
BASELINE_ALLOWED = {"GH-ACCESS": ("baseline_recorded",), "repo-watch": ("baseline_absorbed",),
                    "GH-ORG": ("baseline_recorded",), "estate-watch": ("baseline_absorbed",)}
NOT_CONFIGURED = "not_configured"
# NOT_RUN reasons that mean "not configured" (NOT_CONFIGURED for an optional check). The specific
# ones say why in the report: no_unit_test_projects (PR-06: the solution has no unit test project).
# entra_settings_not_readable (3.4.0, EST-08): the estate reader has no role on the Entra diagnostic
# settings yet (group V: a Global Administrator grants it once); the rest of EST-08 still ran.
# not_selected (4.0.0, F0): the check runs only for some pull requests and this one was not chosen
# (PR-10: a person's pull request that changes no startup file, plan 5.2). Never PASS: the aggregator
# shows it as not running (optional checks only; on a required check it blocks), with DETAIL saying
# why, e.g. "not run: human pull request, no startup files changed". Write it with not_selected().
NOT_SELECTED = "not_selected"
# self_improve_off (4.0.0, FX1): HX-SELFIMPROVE in the nightly while self-improvement is switched off and
# no activity was seen (activity while off is a FAIL); shown as not running, never as a healthy PASS.
NOT_CONFIGURED_REASONS = (NOT_CONFIGURED, "no_unit_test_projects", "entra_settings_not_readable", NOT_SELECTED,
                          "self_improve_off")
KEY_ORDER = (
    "CHECK_ID", "STATUS", "REASON", "PASSED", "TOTAL", "NEW_FINDINGS", "BACKLOG_FINDINGS",
    "RUN_ID", "COMMIT", "LABEL", "DETAIL",
)
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# Line breaks and every other control character: C0, DEL, C1 (U+0085 NEXT LINE is one, and
# str.splitlines() splits on it), U+2028, U+2029, and lone surrogates (a path git decoded with
# surrogateescape). A value written to a result file is always one line (3.3.0 final fix R1-B1).
_SAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]+")


def one_line(value) -> str:
    """The value as it is written to a result file: every character in _SAFE becomes a space."""
    return _SAFE.sub(" ", str(value))


class ContractError(ValueError):
    """A result file is malformed, or a caller tried to break the contract."""


@dataclass
class Result:
    check_id: str
    status: str = "ERROR"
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
        return self.status == "NOT_RUN" and self.reason in NOT_CONFIGURED_REASONS

    def as_lines(self) -> str:
        kv = {
            "CHECK_ID": self.check_id, "STATUS": self.status, "REASON": self.reason,
            "PASSED": self.passed, "TOTAL": self.total, "NEW_FINDINGS": self.new_findings,
            "BACKLOG_FINDINGS": self.backlog_findings, "RUN_ID": self.run_id, "COMMIT": self.commit,
            "LABEL": self.label, "DETAIL": self.detail,
        }
        kv.update(self.extra)
        return "".join(f"{k}={one_line(v)}\n" for k, v in kv.items())


# 4.0.0-beta.4 (FIX7-1): lines a person must see on every run, also when the check passes (the report
# prints a PASS row's detail nowhere). Written as the extra key NOTICE, a JSON list of short lines.
NOTICE_KEY = "NOTICE"
MAX_NOTICES = 10


def notice_value(lines) -> str:
    """The NOTICE value for a list of lines ("" when there are none)."""
    keep = [" ".join(str(x).split())[:300] for x in (lines or []) if str(x).strip()][:MAX_NOTICES]
    return json.dumps(keep, ensure_ascii=True) if keep else ""


def notices(r: "Result | None") -> list[str]:
    """The NOTICE lines of a result ([] when absent; a value that is not a JSON list is one line)."""
    raw = str((r.extra if r else {}).get(NOTICE_KEY, "") or "").strip()
    if not raw:
        return []
    try:
        val = json.loads(raw)
    except ValueError:
        val = [raw]
    if not isinstance(val, list):
        val = [val]
    return [" ".join(str(x).split())[:300] for x in val if str(x).strip()][:MAX_NOTICES]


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


def _read_back(r: Result) -> tuple[str, Result]:
    """The text that would be written for r, and what the reader makes of it. The writer never
    produces a file the reader sees differently (3.3.0 final fix R1-B1): if the check id, status,
    reason or a count does not come back the same, nothing is written and ContractError is raised,
    so the file keeps what was there before (start()'s ERROR check_started)."""
    text = r.as_lines()
    back = parse(text, f"{r.check_id} (as written)")
    for name in ("check_id", "status", "reason", "passed", "total", "new_findings", "backlog_findings"):
        if getattr(back, name) != (one_line(getattr(r, name)).strip() if isinstance(getattr(r, name), str)
                                   else getattr(r, name)):
            raise ContractError(f"{r.check_id}: {name} does not read back as written")
    return text, back


def write(path: Path, r: Result) -> Path:
    text, _ = _read_back(r)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return path


def start(results_dir: Path, check_id: str) -> Path:
    """Write ERROR check_started. Call before any work."""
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
            status, reason = "ERROR", "probe_run_never_passes"
    r = Result(
        check_id=_check_id(check_id), status=status, reason=reason or "", passed=passed, total=total,
        new_findings=int(new_findings), backlog_findings=int(backlog_findings), run_id=env_run_id(),
        commit=env_commit(), label=label, detail=detail, extra={k.upper(): v for k, v in extra.items()},
    )
    write(path_for(results_dir, check_id), r)
    # What the file says, not what was asked for: detail and extra values as written (one line each),
    # so a caller that prints them prints the same text (3.3.0 final fix R1-M3, the Record step's log).
    return _read_back(r)[1]


def not_configured(results_dir: Path, check_id: str, detail: str = "", reason: str = NOT_CONFIGURED) -> Result:
    if reason not in NOT_CONFIGURED_REASONS:
        raise ContractError(f"{reason!r} is not a not-configured reason")
    return finish(results_dir, check_id, "NOT_RUN", reason, detail=detail)


def not_selected(results_dir: Path, check_id: str, detail: str) -> Result:
    """STATUS=NOT_RUN REASON=not_selected: a check that runs only for some pull requests was not
    chosen for this one. detail (required) says why, in the words the report shows."""
    if not str(detail or "").strip():
        raise ContractError(f"{check_id}: not_selected needs a detail saying why it did not run")
    return finish(results_dir, check_id, "NOT_RUN", NOT_SELECTED, detail=detail)


def parse(text: str, source: str = "<text>") -> Result:
    """One result file. Lines end at "\n" only (a "\r" before it is dropped): never at the other
    characters str.splitlines() treats as a line break (U+0085, U+2028, ...), which a value could
    carry. A key given twice is refused: the harness writes each key once, so a second STATUS is
    never legitimate (3.3.0 final fix R1-B1)."""
    kv: dict[str, str] = {}
    for n, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ContractError(f"{source}:{n}: not KEY=VALUE")
        k, v = line.split("=", 1)
        key = k.strip().upper()
        if key in kv:
            raise ContractError(f"{source}:{n}: {key} is given more than once")
        kv[key] = v.split(" #", 1)[0].strip() if key == "STATUS" else v.strip()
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


RESULTS_ARTIFACT = "harness-results-"
FINDINGS_ARTIFACT = "harness-findings-"


def results_digest(results_dir: Path, checks: list[str] | None = None) -> str:
    """sha256 over the result files of one job (names and bytes, sorted). The job publishes it as a
    job output; the verdict recomputes it from the downloaded artifact, so an artifact uploaded
    under that job's name by anything else does not match. With checks: only those checks' files
    (a missing one counts as missing, so deleting it later does not match either)."""
    import hashlib
    h = hashlib.sha256()
    if checks is None:
        for p in sorted(Path(results_dir).glob("*.result")):
            h.update(p.name.encode() + b"\0" + p.read_bytes() + b"\0")
        return h.hexdigest()
    for cid in sorted(set(checks)):
        p = Path(results_dir) / f"{cid}.result"
        h.update(p.name.encode() + b"\0" + (p.read_bytes() if p.is_file() else b"\0MISSING") + b"\0")
    return h.hexdigest()


def seal(results_dir: Path, checks: list[str]) -> str:
    """A seal over some of a job's checks, taken right after they are recorded and before any more
    of the app's own code runs in that job: "PR-01+PR-01-MED:<sha256>". The job publishes its seals
    (step outputs, which later steps cannot change) joined with ";" as its results-digest output."""
    return "+".join(sorted(set(checks))) + ":" + results_digest(results_dir, checks)


# Jobs that run app code more than once and seal their checks in stages, with the exact groups.
# Their digest must be these seals; every other job's digest is one plain sha256.
SEALED_JOBS = {"build-test": {"PR-01+PR-01-MED", "PR-01-CA", "PR-06", "PR-11"}}   # PR-11: 4.0.0 (N3, W2)
DUPLICATE = "!duplicate"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SEAL = re.compile(r"(?P<checks>[A-Z0-9-]+(?:\+[A-Z0-9-]+)*):(?P<sha>[0-9a-f]{64})")


def digest_format_problems(job: str, value: str) -> list[str]:
    """A digest value must be exactly what its job writes: a sha256, or (SEALED_JOBS) seals for the
    expected groups. Anything else (another job's entry, extra groups, a plain sha for a sealed job)
    is refused, so code that changed a job's own output cannot regroup or re-key the seals."""
    if value == DUPLICATE:
        return [f"results of job {job}: more than one digest given for the job"]
    if job not in SEALED_JOBS:
        return [] if _SHA256.fullmatch(value) else [f"results of job {job}: digest {value[:40]!r} is not a sha256"]
    out = []
    for token in value.split(";"):
        if token == "":
            continue
        m = _SEAL.fullmatch(token)
        if not m:
            out.append(f"results of job {job}: seal {token[:40]!r} is not CHECKS:sha256")
        elif m.group("checks") not in SEALED_JOBS[job]:
            out.append(f"results of job {job}: seal for {m.group('checks')} is not one of the job's seal groups")
    return out


TAMPERED, UNVERIFIED = "tampered", "unverified"


def seal_problems(results_dir: Path, job: str, value: str) -> list[str]:
    """Check a job's artifact against its published digest: a plain sha256 over the whole folder, or
    seals (";"-joined "checks:sha256"), where every result file must be under exactly one seal that
    matches."""
    return seal_check(results_dir, job, value)[0]


def seal_check(results_dir: Path, job: str, value: str) -> tuple[list[str], str]:
    """(problems, kind). kind is "" (the artifact matches), TAMPERED (a seal or digest exists and the
    files differ from it, or the digest value is not the job's own format: something changed the
    results or the job output after the harness recorded them) or UNVERIFIED (the job published no
    digest or seal for them: it crashed or was cancelled before that step). Both are refused; the
    kind only decides what the report and the pull request comment say."""
    d = Path(results_dir)
    bad = digest_format_problems(job, value)
    if bad:
        return bad, (UNVERIFIED if value == "" else TAMPERED)
    if job not in SEALED_JOBS:
        got = results_digest(d)
        if value != got:
            return [f"results of job {job} do not match the digest that job published "
                    f"({'none' if not value else value[:12]} != {got[:12]})"], (UNVERIFIED if not value else TAMPERED)
        return [], ""
    out, covered, kind = [], set(), ""
    for token in value.split(";"):
        checks_part, _, sha = token.strip().rpartition(":")
        if not checks_part:
            # A seal step that did not run leaves an empty token; its checks show as unsealed below.
            continue
        checks = checks_part.split("+")
        if covered & set(checks):
            out.append(f"results of job {job}: {', '.join(sorted(covered & set(checks)))} sealed twice")
            kind = TAMPERED
        covered |= set(checks)
        got = results_digest(d, checks)
        if got != sha:
            kind = TAMPERED
            out.append(f"results of job {job} for {', '.join(checks)} changed after they were recorded and sealed "
                       f"({sha[:12] or 'none'} != {got[:12]})")
    for p in sorted(d.glob("*.result")):
        if p.stem not in covered:
            kind = kind or UNVERIFIED
            out.append(f"results of job {job}: {p.stem} is not under any seal that job published")
    return out, kind


def owned_layout(results_dir: Path) -> bool:
    """True when results_dir holds one folder per job artifact (harness-results-<job>/)."""
    d = Path(results_dir)
    return d.is_dir() and any(p.is_dir() and p.name.startswith(RESULTS_ARTIFACT) for p in d.iterdir())


def read_owned(results_dir: Path, owners: dict[str, str], digests: dict[str, str] | None = None,
               rejected: dict[str, str] | None = None) -> tuple[dict[str, Result], list[str]]:
    """Results from per-job artifact folders. A check is accepted only from the artifact of the job
    that owns it (checks.yml `job`); anywhere else it is an error (fail closed), so code that one
    job runs cannot write another job's result. With digests (job -> sha256 from the job outputs),
    a folder whose content does not match its job's digest is an error too.

    rejected, when given, is filled with job -> TAMPERED or UNVERIFIED for every job artifact that
    was refused, and "*" -> TAMPERED when a result turned up in another job's artifact."""
    rejected = {} if rejected is None else rejected
    out: dict[str, Result] = {}
    errors: list[str] = []
    if digests is not None:
        for job in sorted(set(digests) - set(owners.values())):
            errors.append(f"a digest for {job!r}, which is not a job that reports checks")
    for p in sorted(Path(results_dir).rglob("*.result")):
        rel = p.relative_to(results_dir)
        if len(rel.parts) != 2 or not rel.parts[0].startswith(RESULTS_ARTIFACT):
            errors.append(f"result file outside a job artifact: {rel}")
            continue
    for d in sorted(x for x in Path(results_dir).iterdir() if x.is_dir() and x.name.startswith(RESULTS_ARTIFACT)):
        job = d.name[len(RESULTS_ARTIFACT):]
        if digests is not None:
            problems, kind = seal_check(d, job, digests.get(job, ""))
            if problems:
                errors.extend(problems)
                rejected[job] = kind or TAMPERED
                continue
        for p in sorted(d.glob("*.result")):
            try:
                r = read(p)
            except (ContractError, OSError, UnicodeDecodeError) as exc:
                errors.append(str(exc))
                continue
            owner = owners.get(r.check_id)
            if owner is None:
                errors.append(f"unexpected result {r.check_id} in the artifact of job {job}")
                continue
            if owner != job:
                rejected["*"] = TAMPERED
                errors.append(f"result for {r.check_id} came from job {job}; only job {owner} may report it")
                continue
            if r.check_id in out:
                errors.append(f"duplicate result for {r.check_id} ({p})")
                continue
            out[r.check_id] = r
    return out, errors


# --------------------------------------------------------------------------- findings sidecar

MAX_FINDINGS = 200
# Optional finding keys kept in the sidecar, for the pull request comment (prcomment.py).
EXTRA_KEYS = ("rule", "test", "assertion", "package", "version", "advisory", "severity", "via", "fingerprint",
              "suppress_fingerprint", "blocks_from")

# Secret-looking values in free text (a test's assertion message). Shouldly quotes the value it
# compared, so a failing "no default pass phrase" test prints the pass phrase itself.
_KEYWORD_VALUE = re.compile(
    r"(?i)\b(pass(?:word|phrase|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|account[_-]?key|security[_-]?key|"
    r"signing[_-]?key|client[_-]?secret|connection[_-]?string|sig|key)(\s*[:=]\s*|\s+(?:is|was|of)\s+)(\"[^\"]*\"|'[^']*'|[^\s;,]+)")
_QUOTED = re.compile(r"(\"|')([^\s\"']{6,})\1")
# A sentence's full stop after a token is not part of a longer name (Expected <token>.).
_LONG_TOKEN = re.compile(r"(?<![\w/.-])[A-Za-z0-9+/_=-]{16,}(?![\w/-]|\.[\w/-])")
REDACTED = "[redacted]"

# beta.6: provider token shapes, masked whole before anything else, wherever they stand: after "_", "=" or
# a quote, before a full stop, with "_", ".", "-" or "~" inside (a signed token, the stateless GitHub
# installation token ghs_<app id>_<signed token>, an Entra ID client secret), with no upper length cap, and
# Azure key values after their key name (the name stays). The same shapes as the self-improvement secrets
# rules (selfimprove/sanitize.py), kept here rather than imported, so this module does not depend on
# integrity-locked code and lock coverage is unchanged; keep the two in step. Each starts only where it can
# start, so the pass stays linear on large input.
_URL64 = "[A-Za-z0-9_-]"
_AAD = "[A-Za-z0-9_~.-]"
_NOT_AFTER_ALNUM = "(?<![A-Za-z0-9])"
_V = r"(?:[A-Za-z0-9+/]|\\u002[Bb]|\\/)"              # a base64 character, or as System.Text.Json writes it
_PLUS = r"(?:\+|\\u002[Bb])"
_EDGE_L, _EDGE_R = r"(?<![A-Za-z0-9+/\\])", "(?![A-Za-z0-9+/=])"
_SEP = r"""\\?["']?(?:\s*[:=]\s*|\s+)\\?["']?"""
# (pattern, keeps its first group): a key-value shape keeps the key name and masks only the value.
_TOKEN_SHAPES = tuple((re.compile(rx), keep) for rx, keep in (
    # GitHub: "_", "." and "-" only when a digit or capital comes early (a long name is not a token); ends
    # on a letter, digit or "_", so a full stop or dash after it stays.
    (_NOT_AFTER_ALNUM + r"gh[pousr]_(?:(?=[a-z_.-]{0,36}[0-9A-Z])(?=[0-9A-Za-z_.-]{36})"
     r"(?:[0-9A-Za-z_]++|[.-]++(?=[0-9A-Za-z_]))++|[0-9A-Za-z]{36,}+)", False),
    (_NOT_AFTER_ALNUM + r"github_pat_[0-9A-Za-z_]{50,}+", False),
    # A signed token (header.payload.signature), with any prefix in its run of token characters.
    ("(?<!" + _URL64 + ")(?=" + _URL64 + "*?eyJ" + _URL64 + "{10})" + _URL64 + "++\\.eyJ" + _URL64 + "{10,}+\\."
     + _URL64 + "{10,}+", False),
    (_NOT_AFTER_ALNUM + r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Za-z])", False),
    (_NOT_AFTER_ALNUM + r"sk-ant-[A-Za-z0-9_-]{20,}+", False),
    ("(?<!" + _URL64 + ")(?=(?>" + _URL64 + "*?sk-)" + _URL64 + "{20,}?T3BlbkFJ" + _URL64 + "{20})" + _URL64 + "++", False),
    (_NOT_AFTER_ALNUM + r"xox[abposr]-[A-Za-z0-9-]{10,}+", False),
    (_NOT_AFTER_ALNUM + r"AIza[0-9A-Za-z_-]{35,}+", False),
    (_NOT_AFTER_ALNUM + r"npm_[A-Za-z0-9]{36,}+", False),
    (_NOT_AFTER_ALNUM + r"oy2[a-z0-9]{43}(?![A-Za-z0-9])", False),
    # An Entra ID client secret (a digit, then Q~, then 31 to 34 characters): its whole run, so a name
    # joined by "_" before it or a full stop after it goes too.
    ("(?<!" + _AAD + ")(?=(?>" + _AAD + "*?[0-9]Q~)" + _AAD + "{31})" + _AAD + "++", False),
    # Microsoft's identifiable keys (88, 44, 52, annotated 84) and Azure Functions keys.
    (_EDGE_L + _V + "{76}(?:" + _PLUS + "AS" + "t|AC" + "Db|AP" + "IM|" + _PLUS + "AB" + "a|" + _PLUS + "AM" + "C)"
     + _V + "{5}[AQgw]==" + _EDGE_R, False),
    (_EDGE_L + _V + "{33}(?:" + _PLUS + "AS" + "b|" + _PLUS + "AE" + "h|" + _PLUS + "AR" + "m|AI" + "oT|AZ" + "EG|Az" + "Ca)"
     + _V + "{5}[AEIMQUYcgkosw048]=" + _EDGE_R, False),
    (_EDGE_L + _V + "{42}(?:" + _PLUS + "AC" + "R|Az" + "Se)[A-D]" + _V + "{5}" + _EDGE_R, False),
    (_NOT_AFTER_ALNUM + "[A-Za-z0-9]{52}" + "JQ" + "QJ9" + "[A-Za-z0-9]{27}(?![A-Za-z0-9])", False),
    (_NOT_AFTER_ALNUM + _URL64 + "{44}Az" + "Fu" + _URL64 + "{5}[AQgw](?:==|%3[Dd]%3[Dd])", False),
    # Azure key values after their key name: AccountKey= (40 or more); other names and forms, the real
    # lengths; a SAS signature in a query string (30 or more), or at the start of a token or in JSON (43).
    (r"(?i)(accountkey=)" + _V + r"{40,}+={0,2}", True),
    (r"(?i)((?:account|storage)[_-]?key" + _SEP + ")" + _V + "{86}==", True),
    (r"(?i)(access[_-]?key" + _SEP + ")(?:" + _V + "{86}==|" + _V + "{43}=)", True),
    (r"(?i)((?:[?&]|&amp;|\\u0026)sig=)[A-Za-z0-9%+/]{30,}+={0,2}", True),
    (r"""(?i)((?<![A-Za-z0-9_.-])sig=|["']sig["']\s*:\s*["'])(?:[A-Za-z0-9+/]|%2[BF]){43}(?:=|%3D)(?![A-Za-z0-9+/=%])""", True),
))


_CODE_NAME = re.compile(r"^[A-Za-z_.]+$")


def _secretish(token: str, quoted: bool = True) -> bool:
    """A value with letters and digits (a key, a password, a pass phrase), or a long opaque one.
    Quoted: 6+ characters with letters and digits, or 20+. Unquoted: 16+ with letters and digits,
    or 40+. A code name (letters, dots and underscores only, such as Service.Method) stays readable."""
    has_alpha = any(c.isalpha() for c in token)
    has_digit = any(c.isdigit() for c in token)
    if has_alpha and has_digit:
        return True
    if _CODE_NAME.match(token):
        return False
    return len(token) >= (20 if quoted else 40)


def redact(text: str) -> str:
    """Mask values that may be secrets in free text: provider token shapes, whole; anything after a
    password, secret, key or token word; quoted values with letters and digits (or 20+ characters);
    long opaque tokens."""
    text = str(text or "")
    for rx, keep in _TOKEN_SHAPES:
        text = rx.sub((lambda m: m.group(1) + REDACTED) if keep else REDACTED, text)
    text = _KEYWORD_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
    text = _QUOTED.sub(lambda m: f"{m.group(1)}{REDACTED}{m.group(1)}" if _secretish(m.group(2)) else m.group(0), text)
    return _LONG_TOKEN.sub(lambda m: REDACTED if _secretish(m.group(0), quoted=False) and not m.group(0).startswith("GHSA-")
                           else m.group(0), text)


def findings_path(findings_dir: Path, check_id: str) -> Path:
    return Path(findings_dir) / f"{_check_id(check_id)}.json"


def clean_finding(f: dict) -> dict:
    """One display-only finding as the harness keeps it: known keys only, strings (line an int),
    control characters removed, at most 300 characters each, a test assertion redacted. Used when a
    finding is written and again when one is read (3.3.0: a findings file is written by a job that
    may have run the pull request's code, so the reader does not trust its shape either)."""
    line = f.get("line")
    try:
        line = int(line) if line not in (None, "") and not isinstance(line, bool) else None
    except (TypeError, ValueError):
        line = None
    item = {"file": one_line(f["file"])[:300] if f.get("file") else None, "line": line,
            "message": one_line(f.get("message") or "")[:300]}
    for k in EXTRA_KEYS:
        if f.get(k) not in (None, ""):
            # Masked before it is cut, so a token cut at the limit is not left half shown.
            item[k] = redact(one_line(f[k]))[:300] if k == "assertion" else one_line(f[k])[:300]
    return item


def write_findings(findings_dir: Path, check_id: str, findings: list[dict]) -> Path | None:
    """Write the display-only findings list for one check. An empty list removes the file."""
    path = findings_path(findings_dir, check_id)
    if not findings:
        path.unlink(missing_ok=True)
        return None
    clean = [clean_finding(f) for f in findings[:MAX_FINDINGS] if isinstance(f, dict)]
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
        return [clean_finding(f) for f in data[:MAX_FINDINGS] if isinstance(f, dict)] if isinstance(data, list) else []
    return []
