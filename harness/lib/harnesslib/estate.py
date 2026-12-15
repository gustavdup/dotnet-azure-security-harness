"""Nightly estate checks that stay in GitHub Actions.

EST-01 KEV full sweep, EST-02 .NET currency (dotnet_currency.py), EST-04 FortiGate diff
(optional), EST-05 deployed runtime and package hash (optional), EST-06 dependency rescan
(scanners.parse_dotnet_log), EST-07 GitHub alerts summary, AW-HEARTBEAT, and GH-BASELINE
(the vendored repo-baseline tool writes its own result file).

Every external call goes through an injected function, so the logic is unit tested offline.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import paths
from .scanners import Outcome

# AW-HEARTBEAT limit in the harness repo itself, whose own watch runs once a day (3.2.0).
CENTRAL_WATCH_MAX_HOURS = 30.0

HERE = Path(__file__).resolve().parent
AW = HERE.parents[1] / "github" / "advisory-watch"
if str(AW) not in sys.path:
    sys.path.insert(0, str(AW))


def not_configured(detail: str) -> Outcome:
    return Outcome("NOT_RUN", "not_configured", detail=detail)


def _parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# --------------------------------------------------------------------------- EST-01


def kev_sweep(kev_json: dict, manifest_path: Path, aw_state: dict | None, now: datetime, cfg: dict) -> Outcome:
    """FAIL: a high-confidence manifest match in KEV that the advisory watch never recorded.
    INFRA: format changed, too few entries, catalogue too old, or no advisory-watch state."""
    from advisory_watch.feeds.base import FeedError
    from advisory_watch.feeds.cisa_kev import CisaKev
    from advisory_watch.manifest import ConfigError, load_manifest
    from advisory_watch.matching import match_all

    class _Http:
        def __init__(self, data):
            self.data = data

        def get(self, url, params=None, headers=None):
            class R:
                status = 200
                text = ""

                def json(_self):
                    return self.data
            return R()

    try:
        comps = load_manifest(manifest_path)
    except ConfigError as exc:
        return Outcome("INFRA", "manifest_unreadable", detail=str(exc)[:300])
    from advisory_watch.feeds.base import FetchContext

    try:
        res = CisaKev().fetch(FetchContext(http=_Http(kev_json), components=comps, cache={}, options={}))
    except (FeedError, Exception) as exc:  # format change is INFRA
        return Outcome("INFRA", "kev_format", detail=f"{type(exc).__name__}: {exc}"[:300])
    if res.items_fetched < int(cfg.get("min_entries", 1000)):
        return Outcome("INFRA", "kev_entry_count_dropped", detail=f"{res.items_fetched} entries")
    released = str(kev_json.get("dateReleased") or "")
    try:
        age = (now - _parse_ts(released if "T" in released else released + "T00:00:00Z")).days
    except ValueError:
        return Outcome("INFRA", "kev_date_unreadable", detail=released)
    if age > int(cfg.get("max_catalogue_age_days", 14)):
        return Outcome("INFRA", "kev_catalogue_stale", detail=f"dateReleased {released}, {age} days old")
    if not aw_state or "feeds" not in aw_state:
        return Outcome("INFRA", "advisory_watch_state_missing",
                       detail="the nightly compares with the advisory watch's state; restore it from the cache")
    seen = set(((aw_state.get("feeds") or {}).get("cisa_kev") or {}).get("seen") or {})
    matches = [m for m in match_all(res.advisories, comps, "high") if m.confidence == "high"]
    missed = sorted({f"{m.advisory.advisory_id} {m.component.id}" for m in matches
                     if f"advisory-watch:cisa_kev:{m.advisory.advisory_id}:{m.component.id}" not in seen})
    total = len(matches) or 1
    if missed:
        return Outcome("FAIL", "kev_match_not_recorded_by_watch", total - len(missed), total, new_findings=len(missed),
                       detail="; ".join(missed[:10]))
    return Outcome("PASS", "ok", total, total, detail=f"{len(matches)} KEV matches, all recorded by the watch")


# --------------------------------------------------------------------------- EST-07


def github_alerts(gh_get, repo: str, tiers: dict, now: datetime, cfg: dict, suppressed: set[str]) -> Outcome:
    """gh_get(path) -> (status_code, parsed JSON). Open Dependabot alerts, plus code and secret
    scanning alerts when those tiers are on."""
    problems, infra, checked, no_analysis = [], [], 0, False
    max_age = int(cfg.get("max_age_days_high", 7))
    code, body = gh_get(f"/repos/{repo}/dependabot/alerts?state=open&per_page=100")
    checked += 1
    if code != 200 or not isinstance(body, list):
        infra.append(f"dependabot alerts: HTTP {code}")
    else:
        for a in body:
            sev = ((a.get("security_advisory") or {}).get("severity") or "").lower()
            ghsa = (a.get("security_advisory") or {}).get("ghsa_id", "")
            if sev in ("high", "critical") and ghsa not in suppressed:
                age = (now - _parse_ts(a["created_at"])).days
                if age > max_age:
                    pkg = ((a.get("dependency") or {}).get("package") or {}).get("name", "?")
                    problems.append(f"Dependabot #{a.get('number')} {sev} {pkg} {ghsa} open {age} days")
    if tiers.get("code_security"):
        checked += 1
        code, body = gh_get(f"/repos/{repo}/code-scanning/alerts?state=open&per_page=100")
        if code == 404:
            # GitHub answers 404 ("no analysis found") until CodeQL has analysed the default branch once.
            no_analysis = True
            infra.append(NO_CODEQL_ANALYSIS)
        elif code != 200 or not isinstance(body, list):
            infra.append(f"code scanning alerts: HTTP {code}")
        else:
            for a in body:
                sev = ((a.get("rule") or {}).get("security_severity_level") or "").lower()
                if sev in ("high", "critical") and (now - _parse_ts(a["created_at"])).days > max_age:
                    problems.append(f"code scanning #{a.get('number')} {sev} {(a.get('rule') or {}).get('id')}")
    if tiers.get("secret_protection"):
        checked += 1
        code, body = gh_get(f"/repos/{repo}/secret-scanning/alerts?state=open&per_page=100")
        if code != 200 or not isinstance(body, list):
            infra.append(f"secret scanning alerts: HTTP {code}")
        else:
            for a in body:
                problems.append(f"secret scanning #{a.get('number')} {a.get('secret_type_display_name', a.get('secret_type'))}"
                                + (" (push protection bypassed)" if a.get("push_protection_bypassed") else ""))
    if problems:
        return Outcome("FAIL", "open_security_alerts", checked - 1, checked, new_findings=len(problems),
                       detail="; ".join(problems[:10]) + (f" (also INFRA: {'; '.join(infra)})" if infra else ""))
    if infra:
        reason = "no_codeql_analysis_on_default_branch" if no_analysis and len(infra) == 1 else "github_api_error"
        return Outcome("INFRA", reason, detail="; ".join(infra))
    return Outcome("PASS", "ok", checked, checked)


NO_CODEQL_ANALYSIS = ("code scanning alerts: no CodeQL analysis on the default branch yet (HTTP 404). It clears by "
                      "itself after the codeql workflow has run once on the default branch (the first push or merge "
                      "there, or run it by hand); until then code scanning alerts cannot be read")


# --------------------------------------------------------------------------- AW-HEARTBEAT


def watch_heartbeat(gh_get, repo: str, now: datetime, cfg: dict) -> Outcome:
    wf = cfg.get("workflow_file", "advisory-watch.yml")
    limit = float(cfg.get("max_hours_since_success", 10))
    if paths.is_central():
        # The harness repo runs its own watch once a day (3.2.0); product repos every 4 hours.
        limit = max(limit, CENTRAL_WATCH_MAX_HOURS)
    code, body = gh_get(f"/repos/{repo}/actions/workflows/{wf}/runs?status=success&per_page=1")
    if code == 404:
        return Outcome("FAIL", "watch_workflow_missing", 0, 1, new_findings=1, detail=f"{wf} not found")
    if code != 200 or not isinstance(body, dict):
        return Outcome("INFRA", "github_api_error", detail=f"HTTP {code}")
    runs = body.get("workflow_runs") or []
    if not runs:
        return Outcome("FAIL", "watch_never_succeeded", 0, 1, new_findings=1, detail=f"no successful {wf} run")
    last = _parse_ts(runs[0].get("updated_at") or runs[0]["created_at"])
    hours = (now - last).total_seconds() / 3600
    if hours > limit:
        return Outcome("FAIL", "watch_missed_runs", 0, 1, new_findings=1,
                       detail=f"last successful run {last:%Y-%m-%d %H:%M}Z, {hours:.1f} h ago (limit {limit:g} h)")
    return Outcome("PASS", "ok", 1, 1, detail=f"last successful run {hours:.1f} h ago")


# --------------------------------------------------------------------------- EST-05 (optional)


def deployed_runtime(cfg: dict, az, gh_get, repo: str, creds_present: bool) -> Outcome:
    """az(args) -> parsed JSON (raises on failure). Compares each app's runtime setting with the
    expected one and its package-hash tag with the hash in the newest GitHub deployment record."""
    if not cfg.get("enabled"):
        return not_configured("deployed_runtime.enabled is false in .harness/estate.yml (harness/config/estate.yml in the harness repo)")
    apps = cfg.get("apps") or []
    if not creds_present:
        return Outcome("INFRA", "credentials_missing", detail="enabled, but no Azure login (AZURE_CLIENT_ID/TENANT/SUBSCRIPTION vars)")
    if not apps:
        return Outcome("INFRA", "no_apps_configured", detail="enabled with an empty apps list")
    problems, total = [], 0
    for app in apps:
        name, rg = app.get("name"), app.get("resource_group")
        try:
            conf = az(["webapp", "config", "show", "--name", name, "--resource-group", rg])
            res = az(["resource", "show", "--name", name, "--resource-group", rg, "--resource-type", "Microsoft.Web/sites"])
        except Exception as exc:
            return Outcome("INFRA", "azure_unreadable", detail=f"{name}: {type(exc).__name__}: {exc}"[:300])
        total += 1
        runtime = conf.get("linuxFxVersion") or conf.get("netFrameworkVersion") or ""
        exp = app.get("expected_runtime", "")
        if exp and runtime.upper() != exp.upper():
            problems.append(f"{name}: runtime {runtime or '?'} is not {exp}")
        total += 1
        tag = ((res.get("tags") or {}).get(cfg.get("hash_tag", "harness-package-sha256")) or "").lower()
        code, deps = gh_get(f"/repos/{repo}/deployments?environment={app.get('environment', 'prod')}&per_page=1")
        if code != 200 or not isinstance(deps, list):
            return Outcome("INFRA", "github_api_error", detail=f"deployments: HTTP {code}")
        recorded = ""
        if deps:
            payload = deps[0].get("payload") or {}
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except json.JSONDecodeError:
                    payload = {}
            recorded = str(payload.get("package_sha256", "")).lower()
        if not tag:
            problems.append(f"{name}: no {cfg.get('hash_tag')} tag")
        elif not recorded:
            problems.append(f"{name}: no GitHub deployment record with package_sha256")
        elif tag != recorded:
            problems.append(f"{name}: deployed hash {tag[:12]} does not match the recorded {recorded[:12]}")
    if problems:
        return Outcome("FAIL", "deployed_mismatch", total - len(problems), total, new_findings=len(problems), detail="; ".join(problems))
    return Outcome("PASS", "ok", total, total)


# --------------------------------------------------------------------------- EST-04 (optional)

_CFG = re.compile(r"^\s*config\s+(.+?)\s*$")
_END = re.compile(r"^\s*end\s*$")
_VOLATILE = re.compile(r"^\s*(#|set\s+(uuid|passwd|password|private-key|psksecret|ENC)\b)", re.I)


def fortios_sections(text: str) -> dict[str, list[str]]:
    """Top-level `config <path>` blocks, with lines that change between identical backups (the
    header, ENC secrets, uuids) dropped. Secrets are never kept or reported."""
    out: dict[str, list[str]] = {}
    depth, current = 0, None
    for line in text.splitlines():
        m = _CFG.match(line)
        if m:
            depth += 1
            if depth == 1:
                current = m.group(1).strip()
                out.setdefault(current, [])
                continue
        elif _END.match(line):
            depth = max(0, depth - 1)
            if depth == 0:
                current = None
            continue
        if current and not _VOLATILE.match(line) and " ENC " not in line:
            out[current].append(line.strip())
    return out


def _edit_names(lines: list[str]) -> set[str]:
    return {l.split(None, 1)[1].strip('"') for l in lines if l.startswith("edit ") and " " in l}


def fortigate_diff(cfg: dict, source, now: datetime, approved: set[str], creds_present: bool) -> Outcome:
    """source.latest_two() -> [(name, last_modified datetime, text), ...] newest first.
    FAIL on an unapproved change in a watched section. INFRA when a backup is missing, old or
    much smaller: shown red on the first night (EST-04)."""
    if not cfg.get("enabled"):
        return not_configured("fortigate_diff.enabled is false in .harness/estate.yml (harness/config/estate.yml in the harness repo)")
    if not creds_present or not cfg.get("storage_account"):
        return Outcome("INFRA", "credentials_missing", detail="enabled, but no Azure login or storage_account")
    try:
        blobs = source.latest_two()
    except Exception as exc:
        return Outcome("INFRA", "backup_unreadable", detail=f"{type(exc).__name__}: {exc}"[:300])
    if len(blobs) < 2:
        return Outcome("INFRA", "backup_missing", detail=f"{len(blobs)} backup(s) found; two are needed")
    (n_new, t_new, new), (n_old, _t_old, old) = blobs[0], blobs[1]
    if now - t_new > timedelta(hours=float(cfg.get("max_age_hours", 26))):
        return Outcome("INFRA", "backup_stale", detail=f"newest backup {n_new} is from {t_new:%Y-%m-%d %H:%M}Z")
    if len(new) < float(cfg.get("min_size_ratio", 0.5)) * len(old):
        return Outcome("INFRA", "backup_shrunk", detail=f"{n_new} is {len(new)} bytes, previous {len(old)}")
    a, b = fortios_sections(old), fortios_sections(new)
    watched = cfg.get("watched_sections") or []
    changes = []
    for sec in watched:
        if a.get(sec, []) != b.get(sec, []):
            added = sorted(_edit_names(b.get(sec, [])) - _edit_names(a.get(sec, [])))
            removed = sorted(_edit_names(a.get(sec, [])) - _edit_names(b.get(sec, [])))
            key = f"{sec}"
            if key in approved:
                continue
            what = ", ".join([f"+{x}" for x in added] + [f"-{x}" for x in removed]) or "settings changed"
            changes.append(f"{sec}: {what}")
    fw_old = next((l for l in old.splitlines() if l.startswith("#config-version=")), "")
    fw_new = next((l for l in new.splitlines() if l.startswith("#config-version=")), "")
    if fw_old.split(":")[0] != fw_new.split(":")[0] and "firmware" not in approved:
        changes.append("firmware version changed")
    total = len(watched) + 1
    if changes:
        return Outcome("FAIL", "unapproved_config_change", total - len(changes), total, new_findings=len(changes),
                       detail="; ".join(changes))
    return Outcome("PASS", "ok", total, total, detail=f"{n_old} -> {n_new}")


class AzBlobSource:
    """Lists and downloads backups with the az CLI (--auth-mode login, after azure/login)."""

    def __init__(self, az, account: str, container: str, prefix: str, workdir: Path):
        self.az, self.account, self.container, self.prefix, self.workdir = az, account, container, prefix, workdir

    def latest_two(self):
        blobs = self.az(["storage", "blob", "list", "--auth-mode", "login", "--account-name", self.account,
                         "--container-name", self.container, "--prefix", self.prefix, "--num-results", "500"])
        blobs = sorted(blobs, key=lambda b: b["properties"]["lastModified"], reverse=True)[:2]
        out = []
        for b in blobs:
            dest = self.workdir / Path(b["name"]).name
            self.az(["storage", "blob", "download", "--auth-mode", "login", "--account-name", self.account,
                     "--container-name", self.container, "--name", b["name"], "--file", str(dest), "--no-progress"])
            out.append((b["name"], _parse_ts(b["properties"]["lastModified"]), dest.read_text(encoding="utf-8", errors="replace")))
        return out


def approved_change_keys(dir_: Path, today: date) -> set[str]:
    """Approved-change records: YAML files with `section` and `expires`. Expired ones do not count."""
    import yaml

    keys = set()
    if not dir_.exists():
        return keys
    for p in sorted(dir_.glob("*.y*ml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            if date.fromisoformat(str(d["expires"])) >= today:
                keys.add(str(d["section"]))
        except (OSError, KeyError, ValueError, yaml.YAMLError):
            continue
    return keys


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
