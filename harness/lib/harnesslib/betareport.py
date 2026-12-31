"""The beta checks in the nightly notices and the weekly backlog report (4.0.0-beta.7, the beta group, PR E).

One line per beta check this repo runs (betarun.checks: the harness repo's tree, a product repo's pinned
harness on the beta channel only, plan J8): its id, its age from `added`, how many new findings it reported
in the last WINDOW_DAYS days, "ready for a graduation decision" from GRADUATION_DAYS (56) days after `added`
(plan J4: graduation is always a person's action, never a date), and "no result in 30 days" when no beta
run in that window reported it as run. With no beta check there is no line, no section and no GitHub call
(plan J7). Information only: never a check result, never a verdict.

The counts come from the `beta-results` artifacts the beta job uploads (betarun `_cmd_run`, kept 30 days).
Those artifacts are untrusted input: in the harness repo the beta run comes from the pull request's tree, and
any job of a pull request run can upload an artifact with that name. So they are read in memory, one member
by exact name, size capped, the newest artifact per workflow run only (a re-run never counts twice), only
registered beta ids and only whole numbers within MAX_FINDINGS; no text from an artifact is ever shown. A
forged artifact can still change a count; a count is a hint for the person who decides, never a decision.
When the artifacts cannot be read (no token, no repository, an error) the line says so and never claims
"no result".
"""
from __future__ import annotations

import io
import json
import os
import time
import zipfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

GRADUATION_DAYS = 56          # plan J4: the weekly report's "ready for a graduation decision"
WINDOW_DAYS = 30              # the beta-results artifact's retention-days in beta.yml
ARTIFACT = "beta-results"
MEMBER = "beta-results.json"
MAX_ARTIFACT_BYTES = 2_000_000
MAX_MEMBER_BYTES = 2_000_000
MAX_PAGES = 5                 # artifact listing pages of 100
MAX_DOWNLOADS = 100           # artifacts read per report (newest first)
MAX_FINDINGS = 1000           # betarun.MAX_FINDINGS: a check reports at most this many per run
READ_BUDGET_S = 120           # the whole artifact read; what is left unread then counts as not downloaded
QUIET_GRACE_DAYS = 7          # a check this new with no run yet reads "no result yet" and is not due
NIGHTLY_LINES = 6             # the nightly's notices are capped (result.MAX_NOTICES): above this, one summary line


@dataclass
class Seen:
    runs: int = 0             # beta runs in the window that ran this check
    new: int = 0              # new findings over those runs
    unread: int = 0           # artifacts in the window that could not be downloaded (or were left for time)


def parse_artifact(data: bytes, ids: set) -> dict | None:
    """{beta id: (ran, new findings)} from one beta-results zip, or None when it is not one we accept. Never
    raises: a damaged artifact (any pull request run can upload one) counts nothing and blinds nothing else."""
    try:
        return _parse(data, ids)
    except Exception:  # noqa: BLE001 - zlib.error and the like from a damaged member
        return None


def _parse(data: bytes, ids: set) -> dict | None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in zf.infolist() if i.filename == MEMBER]
        if len(infos) != 1:
            return None
        info = infos[0]
        if info.flag_bits & 0x1 or info.file_size > MAX_MEMBER_BYTES or \
                info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            return None
        with zf.open(info) as fh:
            raw = fh.read(MAX_MEMBER_BYTES + 1)
        if len(raw) > MAX_MEMBER_BYTES:
            return None
        doc = json.loads(raw.decode("utf-8"))
    except (zipfile.BadZipFile, ValueError, OSError, RuntimeError, EOFError, NotImplementedError):
        return None
    if not isinstance(doc, dict) or not (type(doc.get("version")) is int and doc["version"] == 1) or not isinstance(doc.get("checks"), list):
        return None
    out: dict = {}
    for c in doc["checks"][:500]:
        if not isinstance(c, dict) or not isinstance(c.get("id"), str) or c["id"] not in ids or c["id"] in out:
            continue
        n = c.get("new_findings")
        ran = c.get("status") == "ran" and type(n) is int and 0 <= n <= MAX_FINDINGS
        out[c["id"]] = (ran, n if ran else 0)
    return out


def _ts(s) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def history(api, repo: str, ids: set, since: datetime, budget: float = READ_BUDGET_S, clock=time.monotonic) -> dict:
    """{beta id: Seen} over the beta-results artifacts created since `since`. api: collect.Api (or a fake
    with get_page and download). Raises RuntimeError when the listing cannot be read."""
    newest: dict = {}                       # workflow run id -> newest artifact of that run
    path = f"/repos/{repo}/actions/artifacts?name={ARTIFACT}&per_page=100"
    for _ in range(MAX_PAGES):
        status, body, nxt = api.get_page(path)
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("artifacts"), list):
            raise RuntimeError(f"the artifact list answered HTTP {status}"[:60])
        arts = [a for a in body["artifacts"] if isinstance(a, dict)]
        for a in arts:
            wr = a.get("workflow_run") if isinstance(a.get("workflow_run"), dict) else {}
            run_id, created = wr.get("id"), _ts(a.get("created_at"))
            if (a.get("name") != ARTIFACT or a.get("expired") or not isinstance(a.get("id"), int)
                    or not isinstance(run_id, int) or created is None or created < since):
                continue
            if run_id not in newest or a["id"] > newest[run_id]["id"]:
                newest[run_id] = a
        if not nxt or (arts and all((_ts(a.get("created_at")) or since) < since for a in arts)):
            break
        path = nxt
    seen = {i: Seen() for i in ids}
    start, unread = clock(), 0
    for a in sorted(newest.values(), key=lambda x: x["id"], reverse=True)[:MAX_DOWNLOADS]:
        if int(a.get("size_in_bytes") or 0) > MAX_ARTIFACT_BYTES:
            continue
        if clock() - start > budget:
            unread += 1
            continue
        data = api.download(f"/repos/{repo}/actions/artifacts/{a['id']}/zip", MAX_ARTIFACT_BYTES)
        if not data:
            unread += 1
            continue
        got = parse_artifact(data, ids)
        for cid, (ran, n) in (got or {}).items():
            if ran:
                seen[cid].runs += 1
                seen[cid].new += n
    for v in seen.values():
        v.unread = unread
    return seen


def default_api():
    """collect.Api with the job token, or None when there is no token or no repository to read."""
    if not os.environ.get("GITHUB_REPOSITORY", "").strip():
        return None
    if not (os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip():
        return None
    from . import collect
    try:
        return collect.Api()
    except collect.CollectError:
        return None


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'s' if n != 1 else ''}"


def line(check, today: date, seen: Seen | None, why_unknown: str = "") -> str:
    """One beta check, plain text. seen None: the beta-results artifacts were not read (why_unknown). The ready
    clause comes before the findings clause, so a notice cut at 300 characters keeps it."""
    parts = [f"added {check.added.isoformat()}, {_plural(max((today - check.added).days, 0), 'day')} old"] if check.added else []
    age = (today - check.added).days if check.added else None
    if age is not None and age >= GRADUATION_DAYS:
        parts.append("ready for a graduation decision (a person graduates it to the gate or removes it)")
    if seen is not None and not seen.runs and seen.unread:
        seen, why_unknown = None, f"{_plural(seen.unread, 'beta-results artifact')} could not be downloaded"
    if seen is None:
        parts.append(f"findings in the last {WINDOW_DAYS} days not known ({(why_unknown or 'not read')[:80]})")
    elif seen.runs:
        parts.append(f"{_plural(seen.new, 'new finding')} in {WINDOW_DAYS} days ({_plural(seen.runs, 'run')})")
    elif age is not None and age < QUIET_GRACE_DAYS:
        parts.append("no result yet")
    else:
        parts.append(f"no result in {WINDOW_DAYS} days")
    head = f"beta check {check.id} ({check.runner}" + (f", issue #{check.issue}" if check.issue else "") + ")"
    return head + ": " + "; ".join(parts)


def lines(today: date, api=None, repo: str = "", home=None, central: bool | None = None,
          channel: str | None = None) -> list[str]:
    """One line per beta check this repo runs; [] when there is none (plan J7: no GitHub call then)."""
    from . import betarun
    from . import policy as P
    try:
        found = betarun.checks(home, central, channel)
    except P.PolicyError:
        return []                           # the gate and the nightly report an unreadable registry already
    if not found:
        return []
    seen, why = None, ""
    if api is None or not repo:
        why = "no token or repository to read the beta-results artifacts with"
    else:
        try:
            since = datetime(today.year, today.month, today.day, tzinfo=timezone.utc) - timedelta(days=WINDOW_DAYS)
            seen = history(api, repo, {c.id for c in found}, since)
        except RuntimeError as exc:         # history's own fixed words (the listing's HTTP status)
            why = f"artifacts not read: {str(exc)[:60]}"
        except Exception as exc:  # noqa: BLE001 - a report line, never a crash of the nightly or the report
            why = f"artifacts not read: {type(exc).__name__}"[:80]
    return [line(c, today, seen.get(c.id) if seen is not None else None, why) for c in found]


def nightly(all_lines: list[str], room: int = NIGHTLY_LINES) -> list[str]:
    """The nightly's share of the notices: every line, or one summary line when there are more than fit (room:
    what the other notices leave of result.MAX_NOTICES, at most NIGHTLY_LINES)."""
    if len(all_lines) <= min(max(room, 1), NIGHTLY_LINES):
        return all_lines
    ready = sum(1 for x in all_lines if "ready for a graduation decision" in x)
    quiet = sum(1 for x in all_lines if f"no result in {WINDOW_DAYS} days" in x)
    return [f"{len(all_lines)} beta checks: {ready} ready for a graduation decision, {quiet} with no result in "
            f"{WINDOW_DAYS} days; the weekly backlog report lists each"]


def needs_a_person(text: str) -> bool:
    """The lines the weekly report counts as due: ready for a decision, or silent for 30 days."""
    return "ready for a graduation decision" in text or f"no result in {WINDOW_DAYS} days" in text
