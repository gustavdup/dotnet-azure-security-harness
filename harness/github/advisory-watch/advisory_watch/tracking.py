"""Open advisory items: a life cycle for matches that must escalate (3.3.0 review I13).

A high-confidence match under a notify_when rule with `escalate_if_open_hours` (N-9: a critical
advisory on an internet-facing component) is tracked from the run that first sees it until a
person records a decision in <settings>/advisory-decisions.yml. Every run writes the tracked items
to the run archive; the notify step sends them to HarnessResults_CL as `advisory_item` rows with a
fixed `due` (first seen + escalate_if_open_hours) and state Open, so the overdue rule in
harness/azure/github/alerts.bicep (overdueBase) escalates an item nobody decided in time. Once a
decision exists the item is sent once more as Resolved (with the same due, which overdueBase needs
to see the newer row) and then kept quiet while the decision holds. The tracked items live in their
own file (load_tracked / save_tracked), saved after every run (3.3.1, W2).

advisory-decisions.yml:

    decisions:
      - advisory_id: FG-IR-26-288
        component_id: fortigate-vpn
        decision: not_affected        # or affected (the fix is tracked elsewhere)
        owner: <who decided>
        approved_by: <a second person, not the owner>
        date: 2026-12-14
        expires: 2027-06-14             # at most 365 days after date
        note: optional free text

A decision needs an approver who is not the owner and an expiry at most MAX_DECISION_DAYS after
its date, like a suppression or an accepted-access entry (3.3.1, W3). An expired decision is left
out, so the item is open again (with a new due) until someone decides it again: a decision made
against one version never stays for good.

A file that cannot be read or has a malformed entry is a configuration error: it never reads as
"no decisions" (everything would stay open, which is safe but hides the mistake) nor as "all
decided".
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import date, datetime
from pathlib import Path

from .manifest import ConfigError, load_yaml

DECISIONS = ("affected", "not_affected")
MAX_DECISION_DAYS = 365
ITEMS_SCHEMA = 1
ITEMS_MAX = 2000               # more open items than this is not a real backlog: refuse, never truncate
ITEMS_FILE_MAX_BYTES = 4 * 1024 * 1024
_DUE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,120}$")


def _day(value) -> date | None:
    if isinstance(value, datetime):
        return value.date()   # a YAML timestamp (2026-12-01 10:00:00): its day (3.3.0 final review F4-9)
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            return None
    return value if isinstance(value, date) else None


def load_decisions(path: Path | None, today: date) -> dict[tuple[str, str], dict]:
    """(advisory_id, component_id) -> {decision, owner, approved_by, date, expires, note}, for the
    decisions that have not expired. None: no decisions file used."""
    if path is None:
        return {}
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"{path.name}: not found (an empty `decisions: []` file means no decisions yet)")
    try:
        data = load_yaml(path)
    except ConfigError:
        raise
    except ValueError as exc:   # PyYAML builds dates itself: 2026-02-30 raises here
        raise ConfigError(f"{path.name}: {exc}") from exc
    if not isinstance(data, dict) or set(data) - {"decisions"}:
        raise ConfigError(f"{path.name}: expected one key, `decisions:` (a list)")
    entries = data.get("decisions")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise ConfigError(f"{path.name}: `decisions` must be a list")
    out: dict[tuple[str, str], dict] = {}
    seen: set[tuple[str, str]] = set()
    for i, e in enumerate(entries):
        where = f"{path.name} decisions[{i}]"
        if not isinstance(e, dict):
            raise ConfigError(f"{where}: expected a mapping")
        extra = set(e) - {"advisory_id", "component_id", "decision", "owner", "approved_by", "date", "expires", "note"}
        if extra:
            raise ConfigError(f"{where}: unknown keys {sorted(extra)}")
        adv, comp = str(e.get("advisory_id") or ""), str(e.get("component_id") or "")
        if not _ID.match(adv) or not _ID.match(comp):
            raise ConfigError(f"{where}: advisory_id and component_id are required")
        if e.get("decision") not in DECISIONS:
            raise ConfigError(f"{where}: decision must be one of {list(DECISIONS)}")
        owner = str(e.get("owner") or "").strip()
        if not owner:
            raise ConfigError(f"{where}: owner is required (who decided)")
        approver = str(e.get("approved_by") or "").strip()
        if not approver:
            raise ConfigError(f"{where}: approved_by is required (a second person, not the owner)")
        if approver.casefold() == owner.casefold():
            raise ConfigError(f"{where}: approved_by must not be the owner")
        d = _day(e.get("date"))
        if d is None or d > today:
            raise ConfigError(f"{where}: date must be a real date (YYYY-MM-DD), not in the future")
        exp = _day(e.get("expires"))
        if exp is None:
            raise ConfigError(f"{where}: expires is required (a real date, at most {MAX_DECISION_DAYS} days after date)")
        if exp < d or (exp - d).days > MAX_DECISION_DAYS:
            raise ConfigError(f"{where}: expires {exp} must be on or after date {d} and at most {MAX_DECISION_DAYS} days after it")
        if (adv, comp) in seen:
            raise ConfigError(f"{where}: a second decision for {adv} / {comp}")
        seen.add((adv, comp))
        if exp < today:
            continue   # expired: the item is open again until someone decides it again
        out[(adv, comp)] = {"decision": e["decision"], "owner": owner[:100], "approved_by": approver[:100],
                            "date": d.isoformat(), "expires": exp.isoformat(), "note": str(e.get("note") or "")[:300]}
    return out


# 2 (4.0.0): the repo watch's keys start with repo-watch (was advisory-watch). A schema 1 file is moved
# aside and its items are tracked again from this run (a clean break: no key is rewritten).
TRACKED_SCHEMA = 2


def load_tracked(path: Path) -> tuple[dict, str]:
    """The tracked items (seen key -> item with first_seen and due) and a note when the file was
    not usable. A missing file is an empty set (a first run). An unreadable one is moved aside and
    read as empty: the items are tracked again from this run, with a new due (named in the log)."""
    path = Path(path)
    if not path.exists():
        return {}, ""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("schema") == TRACKED_SCHEMA and isinstance(doc.get("items"), dict) \
                and all(isinstance(v, dict) and _DUE.match(str(v.get("due") or "")) for v in doc["items"].values()):
            return dict(doc["items"]), ""
        why = "unexpected shape"
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        why = str(exc)
    aside = path.with_name(path.name + ".corrupt")
    try:
        path.replace(aside)
    except OSError:
        pass
    return {}, f"tracked items file {path.name} is unusable ({why}); moved aside, open items are tracked again from this run"


def save_tracked(path: Path, items: dict) -> None:
    """Written atomically after every run, whether or not the dedup state is saved (3.3.1, W2)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tracked-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"schema": TRACKED_SCHEMA, "items": items}, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read_open_items(path: Path) -> list[dict]:
    """Rows from the open-items file the watch wrote to the run archive. Raises ValueError (the
    caller makes it a named ERROR) on a file that is too large or not what the watch writes:
    a bad file never yields a partial set of rows."""
    size = path.stat().st_size
    if size > ITEMS_FILE_MAX_BYTES:
        raise ValueError(f"{path.name}: {size} bytes, over the {ITEMS_FILE_MAX_BYTES}-byte limit")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path.name}: not JSON ({exc})") from exc
    return open_item_rows(doc)


# 3.4.0: the repo watch and the harness repo's estate watch write items. 4.0.0 (TODO row 54): the repo
# watch's check id is repo-watch (was advisory-watch, no alias).
WATCH_CHECK_IDS = ("repo-watch", "estate-watch")


def open_item_rows(doc: dict) -> list[dict]:
    """HarnessResults_CL rows (RecordType advisory_item) from the watch's open-items file.
    Raises ValueError on a file this code did not write."""
    if not isinstance(doc, dict) or doc.get("schema") != ITEMS_SCHEMA or not isinstance(doc.get("items"), list):
        raise ValueError("advisory open-items file: unexpected shape")
    if len(doc["items"]) > ITEMS_MAX:
        raise ValueError(f"advisory open-items file: {len(doc['items'])} items, over the limit of {ITEMS_MAX}")
    rows = []
    for it in doc["items"]:
        if not isinstance(it, dict) or it.get("state") not in ("Open", "Resolved") or not it.get("dedup_key") \
                or not _DUE.match(str(it.get("due") or "")):
            raise ValueError("advisory open-items file: item without dedup_key, a due time or a state")
        cid = it.get("check_id")
        if cid not in WATCH_CHECK_IDS or not str(it["dedup_key"]).startswith(f"{cid}:"):
            raise ValueError(f"advisory open-items file: {str(it['dedup_key'])[:80]} is not a repo-watch or estate-watch item")
        rows.append({"RecordType": "advisory_item", "check_id": it.get("check_id"), "dedup_key": it["dedup_key"],
                     "state": it["state"], "due": it["due"], "severity": it.get("severity"),
                     "advisory_id": it.get("advisory_id"), "component_id": it.get("component_id"),
                     # alert_title and kev are HarnessResults_CL columns (3.3.0, F): a KEV item escalates
                     # through the overdue-kev rule (kev == true), every other one through overdue.
                     "alert_title": it.get("title"), "kev": it.get("kev") is True, "url": it.get("url"),
                     "source": it.get("feed"), "summary": it.get("summary")})
    return rows
