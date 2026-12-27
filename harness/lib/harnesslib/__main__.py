"""Command line for the harness. Run from the repo root with PYTHONPATH=harness/lib:

    python -m harnesslib <command> [options]

Every check command writes ERROR check_started first and a final result file last.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import aggregate as A
from . import app as appcfg
from . import agentadded, analysers, dotnet_currency, estate, guards, notify, paths, policy, report, result, scanholds, scanners, scanprep, tokens, updates, verdict_missing, versions

# Three roots (paths.py): the harness code (HOME), the product repo (REPO) and its settings.
REPO = paths.repo()
HOME = paths.home()
SETTINGS = paths.settings_dir()
CENTRAL = paths.central_config()


def S(name: str) -> Path:
    """A product-owned settings file (SETTINGS/name), else the harness default in CENTRAL."""
    if name in paths.CENTRAL_ONLY:
        return CENTRAL / name
    own = SETTINGS / name
    return own if own.exists() else CENTRAL / name


# --------------------------------------------------------------------------- the pull request's base commit (3.3.1)
# On a pull request the gate reads what it scans (app.yml's scope keys), its dated baselines and its
# clock (rollout.yml timezone_offset_hours) from the base commit, so a pull request cannot narrow the
# scan, baseline its own finding or move "today" for the run that judges it (owner decision 2). The
# base commit comes from the event (HARNESS_BASE_REF, set by pr-gate.yml from
# github.event.pull_request.base.sha; empty on a push, which reads the checkout).

_BASE_OK: set[str] = set()
_SHA40 = re.compile(r"^[0-9a-fA-F]{40}$")


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=False)


def _base(explicit: str = "") -> str:
    """The base commit, or '' on a push. A base that is not a commit in this checkout is a
    configuration error (never a quiet fallback to the pull request's own settings)."""
    ref = (explicit or os.environ.get("HARNESS_BASE_REF", "")).strip()
    if not ref or ref in _BASE_OK:
        return ref
    if not _SHA40.match(ref):
        raise policy.PolicyError(f"the pull request's base commit {ref[:60]!r} is not a commit id")
    if _git("cat-file", "-e", f"{ref}^{{commit}}").returncode != 0:
        raise policy.PolicyError(f"the pull request's base commit {ref[:12]} is not in this checkout, so the gate cannot read "
                                 "what it checks from it: the job's checkout needs fetch-depth: 0")
    _BASE_OK.add(ref)
    return ref


def _git_exists(ref: str, rel: str) -> bool:
    return _git("cat-file", "-e", f"{ref}:{rel}").returncode == 0


def _settings_rel() -> str | None:
    """The settings folder, repo-relative, or None when it is not in the repo (the harness defaults).

    Taken from the path the caller passes (HARNESS_SETTINGS_DIR), never from where a symlink points
    (3.3.1 F-01): a pull request that turns `.harness` into a symlink to a folder the base commit
    does not have would otherwise read as a first install and judge itself by its own app.yml. A
    settings folder that is a symlink, sits under one or holds one is a configuration error."""
    raw = os.environ.get("HARNESS_SETTINGS_DIR", "").strip()
    target = Path(raw) if raw else SETTINGS
    if not target.is_absolute():
        target = REPO / target
    target = Path(os.path.normpath(target))
    for root in dict.fromkeys((Path(os.path.normpath(REPO)), REPO.resolve())):
        try:
            rel = target.relative_to(root)
        except ValueError:
            continue
        cur = root
        for part in rel.parts:
            cur = cur / part
            if os.path.islink(cur):
                raise policy.PolicyError(f"the settings folder {rel.as_posix()} is a symlink or sits under one "
                                         f"({cur.relative_to(root).as_posix()}): the gate reads the settings from the "
                                         "folder the caller names, never through a link. Make it a plain folder")
        if target.is_dir():
            for d, dirs, files in os.walk(target):
                for n in dirs + files:
                    if os.path.islink(os.path.join(d, n)):
                        member = Path(d, n).relative_to(root).as_posix()
                        raise policy.PolicyError(f"{member} in the settings folder is a symlink: the gate reads the "
                                                 "settings from the folder itself, never through a link. Replace it with the file")
        return rel.as_posix() if rel.parts else "."
    return None


def _base_tree_state(ref: str, rel: str) -> str:
    """'tree' when the base commit has the settings folder at that path, 'absent' when it has nothing
    there. A symlink on the path in the base commit is a configuration error (3.3.1 F-01)."""
    parts = Path(rel).parts
    for i in range(1, len(parts) + 1):
        prefix = "/".join(parts[:i])
        out = _git("ls-tree", "-z", ref, "--", prefix).stdout.decode("utf-8", errors="replace")
        entry = next((e for e in out.split("\0") if e and e.split("\t", 1)[-1] == prefix), None)
        if entry is None:
            return "absent"
        if entry.split(" ", 1)[0] == "120000":
            raise policy.PolicyError(f"{prefix} on the base commit is a symlink, so the gate cannot read its settings "
                                     "from there: make the settings folder a plain folder")
    return "tree"


def _base_settings_raw(name: str, ref: str):
    """(state, mapping) for one settings file on the base commit: 'file' (it had one), 'default' (it had
    the settings folder but not this file: the harness default applied), 'absent' (no settings folder:
    the harness was not installed there) or 'outside' (the settings are not in the repo)."""
    rel = _settings_rel()
    if rel is None:
        return "outside", None
    if rel != "." and _base_tree_state(ref, rel) == "absent":
        return "absent", None
    text = _git_show(ref, f"{rel}/{name}")
    if text is not None:
        raw = yaml_text(text)
        if raw is None and text.strip():
            raise policy.PolicyError(f"{rel}/{name} on the base commit is not valid YAML")
        if raw is not None and not isinstance(raw, dict):
            raise policy.PolicyError(f"{rel}/{name} on the base commit: top level must be a mapping")
        return "file", raw or {}
    if _git_exists(ref, rel):
        f = CENTRAL / name
        return "default", (policy.load_yaml(f) if f.exists() else {})
    return "absent", None


def _base_app_raw():
    """The base commit's app.yml (scope keys), or None on a push, on a first install (no settings
    folder on the base) and when the settings are not in the repo."""
    ref = _base()
    if not ref:
        return None
    state, raw = _base_settings_raw("app.yml", ref)
    return raw if state in ("file", "default") else None


def _base_offset(explicit_base: str = "") -> float | None:
    """rollout.yml timezone_offset_hours on the base commit (G11), or None (a push, no rollout there,
    or a value load_rollout would refuse: the pull request's own, already checked, applies)."""
    ref = _base(explicit_base)
    if not ref:
        return None
    state, raw = _base_settings_raw("rollout.yml", ref)
    if raw is None:
        return None
    try:
        off = float(raw.get("timezone_offset_hours", 0))
    except (TypeError, ValueError):
        return None
    return off if -12 <= off <= 14 else None


def _base_switched_off(explicit_base: str = "") -> tuple[set[str] | None, str]:
    """(ids, note): the checks the base commit's rollout.yml switches off (`enabled: false`), so a pull
    request cannot switch a check off for itself (N4: it counts from the next pull request). None on a
    push or when the settings are not in the repo (the run's own rollout.yml decides); an empty set
    when the base had no settings folder, or the base cannot be read (nothing counts as off)."""
    try:
        ref = _base(explicit_base)
        if not ref:
            return None, ""
        state, raw = _base_settings_raw("rollout.yml", ref)
    except policy.PolicyError as exc:
        return set(), f"{exc}; no check counts as switched off on the base commit"
    if state == "outside":
        return None, ""
    gates = (raw or {}).get("gates") if isinstance(raw, dict) else None
    if not isinstance(gates, dict):
        return set(), ""
    return {str(cid) for cid, g in gates.items() if isinstance(g, dict) and g.get("enabled") is False}, ""


def _base_rollout(explicit_base: str = "") -> "policy.Rollout | None":
    """The base commit's rollout modes. A check this pull request switches off is judged with the mode it had
    there (4.0.0 FXR2, GATE-7), and every FAIL is decided with the base mode too, so a pull request cannot
    loosen a mode for itself (4.0.0-beta.6). Resolved by this code with the same agent-added registry as the
    head (policy.parse_base_rollout): only the content of rollout.yml differs between the two sides.

    None: no base (a push, settings outside the repo, a base without the settings folder: a first install).
    A base that cannot be read (not in the checkout, not valid YAML, not a mapping) gives a Rollout with
    `unreadable` set, and an entry that does not parse is in `unread`: those checks are judged block."""
    try:
        ref = _base(explicit_base)
    except policy.PolicyError as exc:
        return policy.Rollout(0.0, {}, policy.Gate("default", "block"), unreadable=str(exc)[:300])
    if not ref:
        return None
    try:
        state, raw = _base_settings_raw("rollout.yml", ref)
    except (policy.PolicyError, OSError, ValueError) as exc:
        return policy.Rollout(0.0, {}, policy.Gate("default", "block"), unreadable=str(exc)[:300])
    if state not in ("file", "default"):
        return None
    try:
        added = {e.check: e.backlog_blocks_from for e in agentadded.load_central(CENTRAL).of("checks")}
    except policy.PolicyError:
        added = {}      # aggregate reports the registry itself and uses its own on both sides
    try:
        # 4.0.0-beta.7: the harness registry's warn_until dates, as the head side has them (aggregate copies the
        # head's onto the base too), so the scope view never shows a registry date as a loosening.
        until = policy.load_registry(CENTRAL / "checks.yml").warn_until()
    except policy.PolicyError:
        until = {}      # aggregate reports the registry itself
    return policy.parse_base_rollout(raw, added, until)


def _only_rollout_change(base_ref: str) -> bool:
    """True when the pull request changes exactly one file, the settings folder's rollout.yml (4.0.0-beta.6,
    R3). It changes no code, so it cannot add a finding: its own modes judge it (as the first baseline,
    3.3.1 F-04). The settings folder is the one the caller names (_settings_rel), in either layout. Any other
    changed file, no settings folder in the repo, or a diff that cannot be read: False."""
    if not base_ref:
        return False
    try:
        roll_rel = _rollout_rel()
    except policy.PolicyError:
        return False
    out = _git("diff", "--name-only", "--no-renames", "--ignore-submodules=none", "-z", base_ref, "HEAD")
    if out.returncode != 0 or roll_rel is None:
        return False
    changed = [f for f in out.stdout.decode("utf-8", errors="replace").split("\0") if f]
    return changed == [roll_rel]


def _base_agent_added(explicit_base: str = "") -> str | None:
    """The harness repo's agent-added.yml at the pull request's base commit (FIX7-4: an entry's added never
    moves), '' when the base has none; None on a push or outside the harness repo."""
    if not paths.is_central():
        return None
    ref = _base(explicit_base)
    if not ref:
        return None
    try:
        rel = Path(os.path.relpath(CENTRAL / agentadded.FILE_NAME, REPO)).as_posix()
    except ValueError:
        return None
    if rel.startswith("../") or not _git_exists(ref, rel):
        return ""
    p = _git("show", f"{ref}:{rel}")
    if p.returncode != 0:
        raise policy.PolicyError(f"{rel} could not be read at the base commit {ref[:12]}")
    return p.stdout.decode("utf-8", "replace")


def _policy_now(explicit_base: str = "") -> tuple[datetime, str]:
    """The clock for a verdict: now, moved so that "today" under the pull request's rollout.yml offset
    is "today" under the base commit's (G11). With the same offset, or on a push, plain now."""
    now = datetime.now(timezone.utc)
    try:
        head = policy.load_rollout(S("rollout.yml")).offset_hours
    except policy.PolicyError:
        return now, ""      # aggregate reports the configuration error itself
    try:
        base = _base_offset(explicit_base)
    except policy.PolicyError as exc:
        return now, f"{exc}; today's date is taken with this pull request's own offset"
    if base is None or base == head:
        return now, ""
    return now + timedelta(hours=base - head), (f"rollout.yml timezone_offset_hours {head:g} in this pull request, {base:g} on "
                                                "the base commit: today's date is taken with the base commit's offset")


RESULTS = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
# Display-only findings (file, line, message) for annotations and the report. Kept apart from
# the result files: they never decide an outcome.
FINDINGS = Path(os.environ.get("HARNESS_FINDINGS_DIR") or RESULTS.parent / "findings")


def _repo_path(file, must_exist: bool = False) -> str | None:
    """A repo-relative path for an annotation, or None for a path outside the repo.

    Deterministic .NET builds write source paths as /_/<repo-relative path>."""
    if not file:
        return None
    text = str(file).replace("\\", "/")
    if text.startswith("/_/"):
        rel = text[3:]
    else:
        p = Path(text)
        if not p.is_absolute():
            rel = p.as_posix().removeprefix("./")
        else:
            try:
                rel = p.resolve().relative_to(REPO).as_posix()
            except (ValueError, OSError):
                return None
    if must_exist and not (REPO / rel).is_file():
        return None
    return rel


def _locate(f: dict) -> dict:
    """File and line for one finding. For a test, the first stack frame that is a file in the repo."""
    if f.get("frames"):
        for file, line in f["frames"]:
            rel = _repo_path(file, must_exist=True)
            if rel:
                return {**f, "file": rel, "line": line}
        return {**f, "file": None, "line": None}
    return {**f, "file": _repo_path(f.get("file"))}


def _finish(check_id: str, o: scanners.Outcome) -> int:
    found = [_locate(f) for f in o.findings]
    result.write_findings(FINDINGS, check_id, found)
    r = result.finish(RESULTS, check_id, **o.finish_kwargs())
    print(f"{check_id}: {r.status} {r.reason} {r.passed}/{r.total} new={r.new_findings} backlog={r.backlog_findings} {scanprep.safe_name(r.detail[:200])}")
    return 0


def _with_start(check_id: str, fn) -> int:
    result.start(RESULTS, check_id)
    try:
        o = fn()
    except tokens.TokenRejected as exc:  # a token secret GitHub refuses: say what to do, not an exception name
        o = scanners.Outcome("ERROR", "token_rejected", detail=str(exc)[:300])
    except Exception as exc:  # anything unexpected: the check stays ERROR, never PASS
        o = scanners.Outcome("ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    return _finish(check_id, o)


_NEXT = re.compile(r'<https://api\.github\.com(/[^>]+)>;\s*rel="next"')


def gh_get_page(path: str, token_from: tuple[str, str] | None = None):
    """(status, parsed JSON, next path or None) for one page of a GitHub list, following the Link
    header (cursor pagination). Same token rules as gh_get."""
    name, token = token_from or (tokens.JOB_TOKEN, tokens.clean(os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN")))
    if token and not tokens.header_safe(token):
        raise tokens.TokenRejected(tokens.unusable_message(name))
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            m = _NEXT.search(r.headers.get("Link") or "")
            return r.status, json.loads(r.read().decode("utf-8")), (m.group(1) if m else None)
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and name != tokens.JOB_TOKEN:
            raise tokens.TokenRejected(tokens.rejected_message(name)) from None
        return exc.code, None, None
    except ValueError:
        raise tokens.TokenRejected(tokens.unusable_message(name)) from None
    except (urllib.error.URLError, TimeoutError):
        return 0, None, None


def gh_get(path: str, token_from: tuple[str, str] | None = None):
    """(status, parsed JSON) for one GitHub API GET. token_from is (name, token) from tokens.pick;
    without it, GH_API_TOKEN (the job token). Raises tokens.TokenRejected when a token SECRET is
    refused or unusable, so the check reports what to do instead of HTTP 401 or an exception."""
    name, token = token_from or (tokens.JOB_TOKEN, tokens.clean(os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN")))
    if token and not tokens.header_safe(token):
        raise tokens.TokenRejected(tokens.unusable_message(name))
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and name != tokens.JOB_TOKEN:
            raise tokens.TokenRejected(tokens.rejected_message(name)) from None
        return exc.code, None
    except ValueError:  # http.client refuses the header; its message would hold the token
        raise tokens.TokenRejected(tokens.unusable_message(name)) from None
    except (urllib.error.URLError, TimeoutError):
        return 0, None


def gh_graphql(query: str, variables: dict, token_from: tuple[str, str] | None = None):
    """(status, parsed JSON) for one GitHub GraphQL query, with the same token rules as gh_get."""
    name, token = token_from or (tokens.JOB_TOKEN, tokens.clean(os.environ.get("GH_API_TOKEN") or os.environ.get("GITHUB_TOKEN")))
    if token and not tokens.header_safe(token):
        raise tokens.TokenRejected(tokens.unusable_message(name))
    data = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    req = urllib.request.Request("https://api.github.com/graphql", data=data, method="POST", headers={
        "Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401 and name != tokens.JOB_TOKEN:
            raise tokens.TokenRejected(tokens.rejected_message(name)) from None
        return exc.code, None
    except ValueError:
        raise tokens.TokenRejected(tokens.unusable_message(name)) from None
    except (urllib.error.URLError, TimeoutError):
        return 0, None


def gh_probe(token: str):
    """(status, lower-case headers) for one cheap API call with this token: the expiry header.
    Raises tokens.TokenRejected (never the header text) when the token cannot be sent at all."""
    token = tokens.clean(token)
    if not tokens.header_safe(token):
        raise tokens.TokenRejected("cannot be sent as a header")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    req = urllib.request.Request("https://api.github.com/" + (f"repos/{repo}" if repo else "rate_limit"), headers={
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
            return r.status, {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}
    except ValueError:
        raise tokens.TokenRejected("cannot be sent as a header") from None


def http_json(url: str):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "harness"}), timeout=30) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8"))


def az(args: list[str]):
    out = subprocess.run(["az", *args, "-o", "json"], capture_output=True, text=True, timeout=300, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"az {' '.join(args[:3])} failed: {out.stderr.strip()[:200]}")
    return json.loads(out.stdout or "null")


def _azure_creds() -> bool:
    return all(os.environ.get(k) for k in ("AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"))


def _today():
    r = policy.load_rollout(S("rollout.yml"))
    try:
        off = _base_offset()
    except policy.PolicyError:
        off = None     # no base commit here (a sparse checkout): the scope reads say so loudly; the clock moves 14 hours at most
    return policy.today_local(r.offset_hours if off is None else off)


# --------------------------------------------------------------------------- commands


def cmd_start(a):
    result.start(RESULTS, a.check)
    return 0


def cmd_finish(a):
    return _finish(a.check, scanners.Outcome(a.status, a.reason, a.passed, a.total, a.new, a.backlog, a.detail or ""))


def cmd_nuget_props(a):
    sup = policy.load_suppressions(S("suppressions.yml"), _today())
    # The PR-01-CA canaries go next to the props file (the runner's temp folder, outside the checkout).
    canaries = analysers.install_canaries(HOME, Path(a.out).resolve().parent / "harness-analyser-canary")
    props = analysers.with_canary(scanners.nuget_props(sup.active), analysers.canary_props(canaries))
    Path(a.out).write_text(props, encoding="utf-8")
    print(f"wrote {a.out} with {sum(1 for s in sup.active if s.nuget_advisory_url)} active NuGet suppressions "
          f"and the PR-01-CA analyser canaries")
    return 0


def cmd_dependency_review_allow(a):
    """GHSA ids from active PR-03 suppressions, comma-separated, for the dependency review action's
    allow-ghsas input. An expired entry is not active, so the advisory blocks again."""
    sup = policy.load_suppressions(S("suppressions.yml"), _today())
    ids = sorted({s.finding for s in sup.active if s.check == "PR-03" and s.finding.upper().startswith("GHSA-")})
    print(",".join(ids))
    return 0


def cmd_parse_dependency_review(a):
    """PR-03 from the dependency review step's outcome and its JSON outputs (env DR_VULNERABLE,
    DR_LICENSES, DR_DENIED; passed through env, never through ${{ }} in a script)."""
    e = os.environ
    return _finish("PR-03", scanners.parse_dependency_review(a.outcome, e.get("DR_VULNERABLE", ""), e.get("DR_LICENSES", ""),
                                                             e.get("DR_DENIED", "")))


def cmd_parse_dotnet(a):
    text = Path(a.log).read_text(encoding="utf-8", errors="replace") if Path(a.log).exists() else ""
    guard = _guard()
    vulnerable, missing = None, ""
    if a.vulnerable:
        try:
            vulnerable = json.loads(Path(a.vulnerable).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            missing = f"dotnet list package --vulnerable gave no report: {str(exc)[:150]}"
        else:
            missing = scanners.vulnerable_list_problem(vulnerable)
            if missing:
                vulnerable = None
    active = policy.load_suppressions(S("suppressions.yml"), _today()).active
    # url -> (severity, id): an entry that states a lower severity than the advisory's is not applied (F-NEW-4).
    urls = {s.nuget_advisory_url: (s.severity, s.id) for s in active if s.nuget_advisory_url}
    missing_canary, projects = None, []
    if a.phase == "build" and text:
        # PR-01-CA (3.3.0): suppressions.yml exceptions, then the canary proof that the security
        # analysers ran in every C# project of the solution (harnesslib analysers).
        # The canary lines come out first (3.3.1, G5): a PR-01-CA exception for CA5351 or CA5350
        # must never drop the canary's own warning and so read as "analysers did not run".
        text, hits = analysers.split_canaries(text, str(REPO))
        text, excepted = analysers.apply_suppressions(text, analysers.exceptions(active), str(REPO))
        for e in excepted:
            print(f"PR-01-CA excepted by suppressions.yml: {e}")
        app = _app()
        projects = analysers.solution_projects((REPO / app.solution).read_text(encoding="utf-8", errors="replace"),
                                               str(Path(app.solution).parent))
        missing_canary = analysers.missing_canaries(hits, projects)
    outs = scanners.parse_dotnet_log(text, a.exit_code, guard["ca_security_rule_pattern"], vulnerable, urls)
    if missing_canary is not None and "PR-01-CA" in outs:
        outs["PR-01-CA"] = analysers.check_canaries(outs["PR-01-CA"], missing_canary, projects)
    if a.phase:
        # The build job records in stages, each sealed before the next app code runs:
        # restore -> PR-01, PR-01-MED; build -> PR-01-CA (scanners.split_dotnet_phase).
        outs = scanners.split_dotnet_phase(outs, a.phase, a.exit_code)
    if not text:
        outs = {k: scanners.Outcome("ERROR", "no_build_log") for k in outs}
    elif missing:
        # The independent package listing did not run: PR-01 and PR-01-MED cannot be a pass.
        for k in ("PR-01", "PR-01-MED"):
            if k in outs and outs[k].status == "PASS":
                outs[k] = scanners.Outcome("ERROR", "vulnerable_package_list_missing", detail=missing)
    if "PR-01" in outs and text:
        outs = _pr01_scope(outs)
    ids = a.only or list(outs)
    for cid in ids:
        target = a.rename.get(cid, cid) if a.rename else cid
        _finish(target, outs[cid])
    return 0


def _nuget_configs() -> dict[str, str]:
    out = {}
    for f in _tracked_files():
        if f.rsplit("/", 1)[-1].lower() == "nuget.config":
            t = _head_read(f)
            if t is not None:
                out[f] = t[:500000]
    return out


def _pr01_scope(outs: dict) -> dict:
    """PR-01 cannot pass when NuGet Audit had no vulnerability data (G9), and it lists the projects
    the restore never saw (F-NEW-3) as backlog findings (owner decision 4: they wait while PR-01's
    rollout lets backlog wait, then block)."""
    o = outs["PR-01"]
    no_data = guards.nuget_config_problems(_nuget_configs())
    if no_data and o.status == "PASS":
        o = scanners.Outcome("ERROR", "nuget_audit_no_vulnerability_source", detail="; ".join(no_data)[:400])
    try:
        outside = _projects_outside()
    except policy.PolicyError as exc:
        return {**outs, "PR-01": scanners.Outcome("ERROR", "harness_config_error", detail=str(exc)[:300])}
    o = scanners.with_scope_backlog(o, outside, "project_outside_solution",
                                    "not in the app.yml solution, so never restored, audited, analysed or tested "
                                    "(add it to the solution, or list it in app.yml projects_not_built)")
    return {**outs, "PR-01": o}


def _manifest(arg: str) -> Path:
    """The stack manifest: --manifest, else <settings>/stack-manifest.yml. Only the harness repo
    falls back to the harness's example manifest; a product repo without its own is a configuration
    error, never a silent run against the example stack (3.3.0 final fix P4-A5)."""
    if arg:
        return REPO / arg
    own = SETTINGS / "stack-manifest.yml"
    if own.exists():
        return own
    if paths.is_central():
        return HOME / "github" / "advisory-watch" / "stack-manifest.yml"
    raise policy.PolicyError(f"{own.relative_to(REPO) if own.is_relative_to(REPO) else own} is missing: the advisory watch "
                             "and EST-01 match this repo's own stack. Copy harness/templates/settings/stack-manifest.yml "
                             "into the settings folder and list the components")


def _app() -> appcfg.App:
    """app.yml. On a pull request the scope keys (appcfg.SCOPE_KEYS) come from the base commit."""
    base_raw = _base_app_raw()
    try:
        app = appcfg.load(REPO, S("app.yml").parent, base_raw=base_raw)
    except policy.PolicyError as exc:
        if base_raw is None:
            raise
        raise policy.PolicyError(f"{exc}. On a pull request {', '.join(appcfg.SCOPE_KEYS)} are read from the base commit: "
                                 "add the new files next to the old ones first, then change them in a pull request of their own, then "
                                 "remove the old files (harness/README.md#rollout-dates)") from None
    return app


def _skip_prefixes() -> tuple[str, ...]:
    """Folders the scope checks leave out: the harness tree, in the harness repo only (as semgrep-excludes)."""
    return ("harness/",) if paths.is_central() else ()


def _head_read(rel: str) -> str | None:
    try:
        return (REPO / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _base_read(ref: str):
    return lambda rel: _git_show(ref, rel)


def _projects_outside() -> list[str]:
    """F-NEW-3: tracked projects outside the solution's closure, less app.yml projects_not_built
    (read from the base commit on a pull request)."""
    app = _app()
    return scanners.projects_outside_solution(_tracked_files(), app.solution, _head_read, app.projects_not_built, _skip_prefixes())


def _bicep_outside() -> list[str]:
    """G3: tracked .bicep files outside app.yml infra_dir (read from the base commit on a pull request)."""
    app = _app()
    return scanners.bicep_outside(_tracked_files(), app.infra_dir, _skip_prefixes()) if app.infra_dir else []


def _guard() -> dict:
    """Guard patterns from the harness (HOME); the allowlists from the product's guard.yml too."""
    g = dict(policy.load_yaml(CENTRAL / "guard.yml") or {})
    own = SETTINGS / "guard.yml"
    if own.exists() and own.resolve() != (CENTRAL / "guard.yml").resolve():
        mine = policy.load_yaml(own) or {}
        unknown = set(mine) - {"version", "harness_anonymous_allowlist", "key_file_allowlist"}
        if unknown:
            raise policy.PolicyError(f"{own.name}: only harness_anonymous_allowlist and key_file_allowlist may be set "
                                     f"in the product settings, not {sorted(unknown)}")
        for k in ("harness_anonymous_allowlist", "key_file_allowlist"):
            g[k] = list(g.get(k) or []) + list(mine.get(k) or [])
    return g


def _test_projects() -> tuple[list[str], list[str]]:
    """(security, unit) test project paths, repo-relative (app.yml decides where and which)."""
    app = _app()
    return _split_test_projects(app.root, app.solution, app.test_globs, app.security_test_projects, _head_read)


def _split_test_projects(root: str, solution: str, globs, patterns, read) -> tuple[list[str], list[str]]:
    """(security, unit) test projects of one tree (read: repo-relative path -> text or None)."""
    sln_dir = str(Path(solution).parent)

    def read_rel(rel):
        return read(scanners.norm_path(f"{sln_dir}/{rel}") if sln_dir != "." else scanners.norm_path(rel)) or ""
    security, unit = scanners.test_projects(read(solution) or "", read_rel, patterns)

    def from_root(rel):
        return rel if root == "." else str(Path(rel).relative_to(root)) if Path(rel).is_relative_to(root) else rel

    def keep(found):
        # .sln paths are relative to the .sln folder; return them repo-relative, filtered by test_globs
        out = []
        for p in found:
            rel = str(Path(sln_dir) / p) if sln_dir != "." else p
            if any(_glob_match(from_root(rel), g) for g in globs):
                out.append(rel)
        return out
    return keep(security), keep(unit)


def _base_tree_app(ref: str, raw: dict):
    """(root, solution, test_globs, security_test_projects) as the base commit's own run saw them, or
    None when its app.yml does not resolve there (then nothing is compared)."""
    data = dict(appcfg.DEFAULTS)
    data.update({k: v for k, v in (raw or {}).items() if v is not None and k != "version"})
    try:
        root = appcfg._clean("root", data["root"])
        sln = str(data["solution"] or "")
        if not sln:
            listed = _git("ls-tree", "--name-only", "-z", ref, "--", "." if root == "." else root + "/").stdout.decode()
            found = [n.rsplit("/", 1)[-1] for n in listed.split("\0") if n.lower().endswith((".sln", ".slnx"))]
            if len(found) != 1:
                return None
            sln = found[0]
        sln = appcfg._join(root, appcfg._clean("solution", sln))
    except policy.PolicyError:
        return None
    return root, sln, list(data["test_globs"] or []), list(data["security_test_projects"] or [])


def _tests_in(project_paths: list[str], files: list[str], read, compiled: bool = False, abstract: set | None = None) -> set[str]:
    """Class.Method of the test methods in the C# files under each project's folder. compiled: only those
    outside every #if block (what any build compiles; recheck of #325, S3). abstract: filled with the
    abstract classes the files declare."""
    from . import weaken
    dirs = {str(Path(p).parent).replace("\\", "/") for p in project_paths}
    out: set[str] = set()
    for f in files:
        if not f.lower().endswith(".cs") or "/bin/" in f or "/obj/" in f:
            continue
        if any(d == "." or f.startswith(d + "/") for d in dirs):
            text = read(f) or ""
            out |= scanners.test_names(weaken._outside_conditionals(text) if compiled else text)  # noqa: SLF001
            if abstract is not None:
                abstract |= scanners.abstract_types(text)
    return out


def _allowed_removals(check: str) -> set[str]:
    """Findings an active, approved entry allows to disappear (check PR-06-SEC: Class.Method or a project
    name; PR-06: a project name). approved_by must be someone other than the owner."""
    active = policy.load_suppressions(S("suppressions.yml"), _today()).active
    return {s.finding.strip() for s in active if s.check == check and s.approved_by.strip()
            and s.approved_by.strip().lower() != s.owner.strip().lower()}


def _agent_pr() -> bool:
    """True when this pull request is an agent's, by the same rule as HX-BOTPR (botpr.applies), from the
    event values the workflow step passes in its own env: block (HARNESS_PR_AUTHOR, HARNESS_PR_AUTHOR_TYPE,
    HARNESS_PR_HEAD_REF, HARNESS_AGENT_LOGINS), and HARNESS_PR_CLASS when the step passes it."""
    from . import botpr
    author = os.environ.get("HARNESS_PR_AUTHOR", "").strip()
    if not author or not _base():
        return False
    # 4.0.0-beta.5 (PR325b-S4, review A4): the class prclass.classify gave (commit authors and
    # committers included), read with a token in an earlier step before any app code ran (`pr-class`).
    # It can only make the rule stricter.
    if _classified_agent():
        return True
    facts = botpr.PrFacts(repo="", pr_number=0, author_login=author,
                          author_type=os.environ.get("HARNESS_PR_AUTHOR_TYPE", "").strip(),
                          head_ref=os.environ.get("HARNESS_PR_HEAD_REF", "").strip())
    return botpr.applies(facts, botpr.parse_agent_logins(os.environ.get("HARNESS_AGENT_LOGINS", "")))


def _classified_agent() -> bool:
    """HARNESS_PR_CLASS, when the step passes it: anything but person or dependabot (empty: the class
    step did not finish) is an agent's pull request. Not passed: no class (the env rule alone)."""
    if "HARNESS_PR_CLASS" not in os.environ:
        return False
    return os.environ["HARNESS_PR_CLASS"].strip() not in ("person", "dependabot")


def _pr_class() -> str:
    """prclass.classify for this run's pull_request event, read with GH_TOKEN (read only); "agent" when
    anything is missing or fails (fail closed); "" when the event is not a pull request."""
    event_path, token = os.environ.get("GITHUB_EVENT_PATH", ""), os.environ.get("GH_TOKEN", "")
    from . import prclass
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return prclass.AGENT
    if not isinstance(event, dict) or "pull_request" not in event:
        return ""
    if not token:
        return prclass.AGENT
    from .selfimprove import gh as ghmod
    try:
        gh = ghmod.client(token_env="GH_TOKEN", read_only=True)
    except ghmod.GitHubError:
        return prclass.AGENT
    cls, _ = prclass.classify(event, gh)
    return cls


def cmd_pr_class(a):
    """Print this pull request's class (agent, person, dependabot) for a later step (PR-06)."""
    print(_pr_class() or "none")
    return 0


def _removed_tests(kind: str) -> tuple[list[str], list[str], dict[str, bool]]:
    """(removed projects, removed tests, kept tests) for one kind of test project, compared with the base
    commit (G6, F-NEW-5). Empty on a push and on a first install. Tests (Class.Method, read from the
    source) are compared for the security tests, and for the unit tests of an agent's pull request
    (review of #325: the run is the judge of "a test deleted or skipped", whatever the syntax); a
    person's unit test may come and go, a unit test project may not. kept: the base's tests the pull
    request still has in its source (each must run, and a skip is not a pass), outside any #if block on
    the base (a DEBUG-only test does not run in the gate's Release build, on the base either; recheck of
    #325, S3), each mapped to True when its class is abstract on the base (it runs under a derived
    class's name)."""
    ref = _base()
    raw = _base_app_raw()
    if not ref or raw is None:
        return [], [], {}
    base_app = _base_tree_app(ref, raw)
    if base_app is None:
        # Never a quiet skip: the comparison could not be made.
        raise policy.PolicyError("app.yml on the base commit does not name a solution that exists there (set solution:), "
                                 "so the test projects cannot be compared with it")
    b_root, b_sln, _, _ = base_app
    app = _app()   # the scope keys are the base commit's already
    base_read = _base_read(ref)
    b_sec, b_unit = _split_test_projects(b_root, b_sln, app.test_globs, app.security_test_projects, base_read)
    h_sec, h_unit = _test_projects()
    base_p, head_p = (b_sec, h_sec) if kind == "security" else (b_unit, h_unit)
    check = "PR-06-SEC" if kind == "security" else "PR-06"
    allowed = _allowed_removals(check)
    head_names = {Path(p).stem.lower() for p in head_p}
    gone = sorted({Path(p).stem for p in base_p if Path(p).stem.lower() not in head_names} - allowed)
    tests: list[str] = []
    kept: dict[str, bool] = {}
    if kind == "security" or _agent_pr():
        base_files = [f for f in _git("ls-tree", "-r", "--name-only", "-z", ref).stdout.decode().split("\0") if f]
        b_tests, h_tests = _tests_in(base_p, base_files, base_read), _tests_in(head_p, _tracked_files(), _head_read)
        tests = scanners.removed_tests(b_tests, h_tests, allowed)
        abstract: set = set()
        compiled = _tests_in(base_p, base_files, base_read, compiled=True, abstract=abstract)
        kept = {t: t.rsplit(".", 1)[0] in abstract for t in sorted(compiled & h_tests) if t not in allowed}
    return gone, tests, kept


def _with_removed(o: scanners.Outcome, kind: str, gone: list[str], tests: list[str], not_run: list[str] = ()) -> scanners.Outcome:
    if not gone and not tests and not not_run:
        return o
    check = "PR-06-SEC" if kind == "security" else "PR-06"
    label = "security test" if kind == "security" else "unit test"
    items = ([(p, f"test project {p} is gone") for p in gone] + [(t, f"{label} {t} is gone") for t in tests]
             + [(t, f"{label} {t} is in the source but did not run (if it does not run on the base commit either, a "
                    "filter the repo already has for example, a person adds it to suppressions.yml)") for t in not_run])
    what = [x for _, x in items]
    # An agent's pull request that loses a unit test, or keeps it in the source where it no longer runs,
    # is tests_fewer (review of #325); a removed unit test project stays unit_test_project_removed.
    reason = ("security_test_removed" if kind == "security" else
              "unit_test_project_removed" if gone else "tests_fewer")
    found = [{"file": None, "line": None, "rule": reason, "test": name,
              "message": f"{x} (the base commit has it). A removal needs an approved, dated {check} entry in "
                         "suppressions.yml (approved_by someone other than the owner)"} for name, x in items]
    detail = "removed since the base commit: " + scanners._short(what, 8)
    if o.status == "ERROR":
        return scanners.Outcome("ERROR", o.reason, detail=(detail + "; " + o.detail)[:400], findings=list(o.findings) + found)
    # The removal is the cause and names the reason, also when the run failed first. "no tests found" is
    # only the result of the removal then, and its detail (it names app.yml require_unit_tests, which
    # may not be set) would mislead; any other earlier failure (a test that failed) stays in the detail.
    prior = "" if o.status == "FAIL" and o.reason == f"no_{kind}_tests_found" else o.detail
    return scanners.Outcome("FAIL", reason, o.passed, max(o.total, 1),
                            new_findings=o.new_findings + len(what), backlog_findings=o.backlog_findings,
                            detail=(detail + (f"; {prior}" if prior else ""))[:400], findings=list(o.findings) + found)


def _glob_match(path: str, pattern: str) -> bool:
    """`**` any depth (also none), `*` one path segment."""
    import re
    rx, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            rx += "(?:.*/)?"; i += 3
        elif pattern.startswith("**", i):
            rx += ".*"; i += 2
        elif pattern[i] == "*":
            rx += "[^/]*"; i += 1
        else:
            rx += re.escape(pattern[i]); i += 1
    return re.fullmatch(rx, path) is not None


def cmd_test_projects(a):
    """One project per line. --from-root prints them relative to app.yml root (dotnet runs there)."""
    app = _app()
    security, unit = _test_projects()
    for p in security if a.kind == "security" else unit:
        print(app.from_root(p) if a.from_root else p)
    return 0


def cmd_app_env(a):
    """APP_ROOT, APP_SOLUTION, APP_GLOBAL_JSON, APP_INFRA_DIR lines for $GITHUB_ENV (.harness/app.yml; harness/config/app.yml in the harness repo)."""
    print("\n".join(appcfg.env_lines(_app())))
    return 0


def cmd_parse_trx(a):
    paths = sorted({Path(p) for g in a.glob for p in glob.glob(g, recursive=True)})
    expect = list(a.expect or [])
    if a.projects:
        def run():
            security, unit = _test_projects()
            projects = security if a.projects == "security" else unit
            gone, tests, kept = _removed_tests(a.projects)
            # A base test still in the source must also run: a class made internal or abstract, or a method
            # behind #if, stays in the source but leaves the run. Matched as Class.Method (recheck of #325,
            # M3); a test of a class abstract on the base runs under a derived class's name, so any class
            # that ran the method counts for it.
            ran = scanners.trx_class_methods(paths) if paths else set()
            ran_methods = {r.rsplit(".", 1)[-1] for r in ran}
            not_run = sorted(t for t, abstract in kept.items()
                             if t not in ran and not (abstract and t.rsplit(".", 1)[-1] in ran_methods)) if ran else []
            if not projects:
                o = scanners.Outcome("FAIL", f"no_{a.projects}_tests_found", 0, 1, new_findings=1,
                                     detail=("no test project name matches app.yml security_test_projects"
                                             if a.projects == "security" else
                                             "the solution has no test project other than the security tests "
                                             "(app.yml require_unit_tests: true)"))
            else:
                o = scanners.parse_trx(paths, expect + [Path(p).stem for p in projects])
            # A test or test project the base commit has and this pull request does not (G6, F-NEW-5).
            return _with_removed(o, a.projects, gone, tests, not_run)
        if a.projects == "unit":
            try:
                # NOT_CONFIGURED only when no unit test project disappeared since the base commit (F-NEW-5):
                # removing them is not a way to switch PR-06 off.
                none = not _test_projects()[1] and not _app().require_unit_tests and not _removed_tests("unit")[0]
            except Exception:  # noqa: BLE001 - run() reports it as ERROR
                none = False
            if none:
                # Only security test projects, or none: PR-06 has nothing to run. Not a pass and not a
                # failure: NOT_CONFIGURED with the reason in the report. app.yml require_unit_tests: true
                # makes it a failure (no_unit_tests_found; unit_test_project_removed if a project was removed).
                result.not_configured(RESULTS, a.check, "no_unit_test_projects: the solution has no test project other "
                                      "than the security tests (app.yml security_test_projects)", reason="no_unit_test_projects")
                return 0
        return _with_start(a.check, run)
    return _finish(a.check, scanners.parse_trx(paths, expect))


def cmd_parse_junit(a):
    paths = sorted({Path(p) for g in a.glob for p in glob.glob(g, recursive=True)})
    expect = list(a.expect or [])
    base = None
    if getattr(a, "base_tests", ""):
        # A pull request: the base commit's collection is the floor (FIX4-5); missing or failed is ERROR.
        base = scanners.read_base_tests(Path(a.base_tests), expect or sorted(p.stem for p in paths))
    trees = dict(t.split("=", 1) for t in (getattr(a, "tree", None) or []) if "=" in t)
    rev = str(getattr(a, "head_rev", "") or "")
    if rev:
        # FIX5-3: "still defined" is read from the commit, not from the work tree the tests ran in.
        if not re.fullmatch(r"[0-9a-f]{40}", rev):
            return _finish(a.check, scanners.Outcome("ERROR", "base_tests_unreadable", detail=f"--head-rev {rev[:60]!r} is not a commit id"))
        readers = {k: scanners.git_reader(REPO, rev, v) for k, v in trees.items()}
    else:
        readers = {k: Path(v) for k, v in trees.items()}
    added_paths, added_files = None, None
    if getattr(a, "added_list", ""):
        # SEC5-4: the added test files ran in their own job; its JUnit files and the list of those files.
        added_files = {}
        try:
            lines = Path(a.added_list).read_text(encoding="utf-8").splitlines()
        except OSError:
            return _finish(a.check, scanners.Outcome("ERROR", "added_tests_missing", detail="the list of added test files is missing"))
        for line in lines:
            suite, _, rel = line.partition("\t")
            if suite and rel:
                added_files.setdefault(suite, set()).add(rel)
        added_paths = sorted({Path(p) for g in (getattr(a, "added_glob", None) or []) for p in glob.glob(g)})
    return _finish(a.check, scanners.parse_junit(paths, expect, base, readers, added_paths, added_files))


def cmd_parse_gitleaks(a):
    reports = dict(x.split("=", 1) for x in a.report)
    # 4.0.0-beta.5 FR10-1: the scan-prep manifest is required; without it PR-04 is ERROR.
    return _finish("PR-04", scanners.parse_gitleaks(reports, a.prep, require_prep=True))


def cmd_keyfiles(a):
    guard = _guard()
    files = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    files = [f for f in files if f]

    def read(f):
        try:
            return (REPO / f).read_text(encoding="utf-8", errors="replace")[:200000]
        except OSError:
            return ""
    def read_bytes(f):
        try:
            return (REPO / f).read_bytes()[:200000]
        except OSError:
            return b""
    # A key_file_allowlist line counts only with an active PR-04-KEYS suppression naming the path
    # (owner, reason, expiry); a line without one fails HX-SUPPRESS (3.3.0 final fix R1-M2).
    backed = policy.key_files_allowed(policy.load_suppressions(S("suppressions.yml"), _today()).active)
    allow = [str(p).strip() for p in guard.get("key_file_allowlist") or [] if str(p).strip() in backed]
    o = scanners.scan_key_files(files, read, guard["key_file_extensions"], guard["pem_private_key_marker"], allow,
                                read_bytes, tuple(guard.get("content_checked_key_extensions") or (".pem", ".snk")))
    return _finish("PR-04-KEYS", o)


def _anonymous_allowlists() -> dict[str, str]:
    """Product-side login allowlists, name -> text: app.yml anonymous_allowlist_file and the product
    guard.yml harness_anonymous_allowlist. Each line needs an active PR-05 suppression (HX-SUPPRESS)."""
    out = {}
    rel = _app().anonymous_allowlist_file
    if rel and (REPO / rel).is_file():
        out[rel] = (REPO / rel).read_text(encoding="utf-8", errors="replace")
    own = SETTINGS / "guard.yml"
    if own.exists() and own.resolve() != (CENTRAL / "guard.yml").resolve():
        listed = (policy.load_yaml(own) or {}).get("harness_anonymous_allowlist") or []
        if listed:
            out[f"{own.name} harness_anonymous_allowlist"] = "\n".join(str(x) for x in listed)
    return out


def cmd_parse_semgrep(a):
    # PR-05 (3.3.0): a method may be called without a login only through an active PR-05 suppression
    # (owner, reason, expiry) or the harness's own guard.yml list. The login allowlist file mirrors
    # them for the security tests; HX-SUPPRESS fails any line of it no suppression backs.
    central = policy.load_yaml(CENTRAL / "guard.yml") or {}
    today = _today()
    active = policy.load_suppressions(S("suppressions.yml"), today).active
    allow = set(central.get("harness_anonymous_allowlist") or []) | set(analysers.anonymous_allowed(active))
    baseline = set()
    if a.baseline and Path(a.baseline).exists():
        baseline = set(json.loads(Path(a.baseline).read_text(encoding="utf-8")).get("fingerprints") or [])
    suppressed = policy.fingerprint_suppressions(active)
    windows = agentadded.load_central(CENTRAL).rule_windows(scanners.SEMGREP_CHECKS, today)   # D14
    outs = scanners.parse_semgrep(Path(a.report), a.diff_aware, baseline, allow, locked=_locked_rules(), today=today,
                                  suppressed=suppressed, read_source=scanners.read_repo_file(REPO), windows=windows,
                                  prep=a.prep, require_prep=True)
    for cid, o in outs.items():
        _finish(cid, o)
    if not a.diff_aware and Path(a.report).is_file():
        # A full scan (a push to the default branch): every finding's fingerprint, uncapped, in the
        # baseline file format, so the run archive holds a ready backlog baseline
        # (findings/harness-findings-semgrep/semgrep.baseline.json). Display only; never read back.
        try:
            FINDINGS.mkdir(parents=True, exist_ok=True)
            (FINDINGS / "semgrep.baseline.json").write_text(json.dumps(scanners.semgrep_baseline(Path(a.report)), indent=1) + "\n",
                                                             encoding="utf-8")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"::warning title=semgrep baseline::fingerprint file not written: {str(exc)[:200]}")
    return 0


def cmd_semgrep_baseline(a):
    """Write a dated-baseline file from a Semgrep JSON report of a full scan (harness/README.md#rollout-dates)."""
    data = scanners.semgrep_baseline(Path(a.report))
    out = Path(a.out)
    if out.exists() and a.merge:
        old = json.loads(out.read_text(encoding="utf-8")).get("fingerprints") or []
        data["fingerprints"] = sorted(set(old) | set(data["fingerprints"]))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(data['fingerprints'])} fingerprints. Set rollout.yml baselines.semgrep.file to it and "
          f"an expires date; the baseline covers PR-02 and PR-05 backlog findings. PR-02-HX findings are never backlog: "
          f"an exception is a PR-02-HX suppression (python -m harnesslib locked-findings).")
    return 0


def cmd_parse_checkov(a):
    def run():
        base = _base(getattr(a, "base_ref", "") or "")
        if base:
            # A pull request is judged against the base commit's dated baseline (G2): a key only the pull
            # request's baseline has is a new finding, as for WF-02. The first baseline (3.3.1 F-04): with
            # none on the base commit, a pull request that changes nothing but baseline files is judged
            # against its own, since no finding can come from it.
            keys = _baseline_keys("checkov", base)
            if not keys and _only_baseline_change(base):
                keys = _baseline_keys("checkov")
        else:
            keys = scanners.checkov_baseline_keys(Path(a.baseline)) if a.baseline else set()
        today = _today()
        sup = policy.load_suppressions(S("suppressions.yml"), today)
        # D14: a custom check an agent added warns on files the pull request does not change, until its date.
        windows = {r: d for (_c, r), d in agentadded.load_central(CENTRAL).rule_windows("PR-07", today).items()}
        harness = _harness_iac_reports(getattr(a, "harness_report", None))
        changed = _changed_since(base) if ((windows or harness) and base) else None
        o = scanners.parse_checkov(Path(a.report), baseline_keys=keys, scan_dir=a.dir or _app().infra_dir, suppressions=sup.active,
                                   windows=windows, changed=changed if windows else None)
        # Bicep outside infra_dir (G3): Checkov never saw it. Backlog findings (owner decision 4).
        o = scanners.with_scope_backlog(o, _bicep_outside(), "bicep_outside_infra_dir",
                                        "outside app.yml infra_dir, so Checkov never scans it (move it under infra_dir)")
        if harness:
            # 4.0.0-beta.6 (#308): the harness's own Bicep, harness repo only; warns first (HARNESS_IAC_UNTIL).
            o = scanners.with_harness_iac(o, scanners.harness_iac(harness, sup.active, changed, today))
        return o
    return _with_start("PR-07", run)


def _harness_iac_reports(values) -> list[tuple[Path, str]]:
    """--harness-report REPORT:DIR values (DIR: the folder given to Checkov's -d, empty for -f). Read in the
    harness repo only (paths.is_central(), never decided by the checkout): a product repo's PR-07 is its
    infra_dir alone."""
    if not values or not paths.is_central():
        return []
    out = []
    for v in values:
        report, _, d = str(v).rpartition(":")
        out.append((Path(report), d.strip().strip("/")))
    return out


def cmd_checkov_canary(a):
    problems = scanners.checkov_canary_problems(Path(a.report), HOME / scanners.CHECKOV_CUSTOM_DIR_IN_HOME)
    for p in problems:
        print(f"::error title=PR-07 custom checks::{p}")
    if not problems:
        print("PR-07 custom checks loaded: " + ", ".join(scanners.custom_check_ids(HOME / scanners.CHECKOV_CUSTOM_DIR_IN_HOME)))
    return 3 if problems else 0


def cmd_iac_scope(a):
    """Print the folder Checkov scans, or "none". For app.yml infra_dir: none, record PR-07 and
    PR-07-BASICAUTH as NOT_CONFIGURED with the reason, unless the repo holds a .bicep file anywhere
    (then PR-07 FAILs: infra_dir: none would hide that code from the scan)."""
    app = _app()
    if app.infra_dir:
        print(app.infra_dir)
        return 0
    bicep = sorted(f for f in _tracked_files() if f.lower().endswith(".bicep") and not f.startswith(_skip_prefixes() or ("\0",)))
    if bicep:
        detail = (f"app.yml says infra_dir: none, but the repo holds {len(bicep)} .bicep file(s), e.g. "
                  f"{', '.join(bicep[:5])}: set infra_dir to their folder")
        for cid in ("PR-07", "PR-07-BASICAUTH"):
            result.finish(RESULTS, cid, "FAIL", "infra_none_but_bicep_present", total=len(bicep), new_findings=len(bicep),
                          detail=detail)
    else:
        for cid in ("PR-07", "PR-07-BASICAUTH"):
            result.not_configured(RESULTS, cid, "app.yml infra_dir: none (this repo has no Bicep infrastructure code)")
    print("none")
    return 0


def cmd_bicep_guard(a):
    if not _app().infra_dir:
        return 0                       # recorded by iac-scope

    def run():
        o = guards.bicep_basic_auth(guards.read_tree(REPO, f"{_app().infra_dir}/**/*.bicep"))
        # The basic-auth guard is a static read, so it reads the Bicep outside infra_dir too (G3), on its
        # own (a policy there must never cover a site in infra_dir). A web app there that allows basic
        # auth is a finding; one the guard cannot read only adds a note: PR-07 lists the file already
        # (bicep_outside_infra_dir), under owner decision 4's warn window.
        strays = {f: t for f in _bicep_outside() if (t := _head_read(f)) is not None}
        if not strays:
            return o
        so = guards.bicep_basic_auth(strays)
        if so.status == "FAIL":
            if o.status == "PASS":
                return so
            if o.status == "FAIL":
                return scanners.Outcome("FAIL", o.reason, o.passed, o.total + so.total, new_findings=o.new_findings + so.new_findings,
                                        detail=f"{o.detail}; {so.detail}"[:400], findings=list(o.findings) + list(so.findings))
        elif so.status == "ERROR" and o.status in ("PASS", "FAIL"):
            o.detail = (o.detail + "; " if o.detail else "") + f"outside infra_dir, not read: {so.detail}"[:200]
        return o
    return _with_start("PR-07-BASICAUTH", run)


def cmd_wf_guard(a):
    files = guards.read_tree(REPO, ".github/workflows/*.yml") | guards.read_tree(REPO, ".github/workflows/*.yaml")
    sync = updates.sync_problems(S("updates.yml"), REPO / ".github" / "dependabot.yml")
    # A product repo's run (harness from a released image): the callers must point at that release's source.
    source = _product_source() or ("" if paths.is_workspace() or paths.source() else "unknown (the harness image has no SOURCE)")
    tpl = HOME / "templates" / "caller" / "pr-gate.yml"
    template = ((yaml_load(tpl).get("jobs") or {}).get("verdict")) if tpl.exists() else None
    # One run, two checks: WF-01 (gate integrity, locked) and WF-02 (workflow hygiene, dated baseline).
    for cid in ("WF-01", "WF-02"):
        result.start(RESULTS, cid)
    try:
        base = _base(getattr(a, "base_ref", "") or "")
        both = guards.with_dependabot_sync(guards.workflow_hardening(files, harness_source=source, verdict_template=template), sync)
        if base:
            # The settings folder the gate reads must be the one the base commit's callers pass (G8).
            base_files = {}
            for f in _git("ls-tree", "--name-only", "-z", base, "--", ".github/workflows/").stdout.decode().split("\0"):
                if f.lower().endswith((".yml", ".yaml")):
                    base_files[f.split("/", 2)[-1]] = _git_show(base, f) or ""
            used = os.environ.get("HARNESS_SETTINGS_DIR", "").strip()
            both = guards.with_problems(both, guards.settings_dir_problems(
                guards.gate_settings_dirs({k.split("/")[-1]: v for k, v in files.items()}),
                guards.gate_settings_dirs(base_files), used))
            # FR12-3: no harness pin older than the base commit's (an intentional rollback: a person's pull
            # request with the rollback label, added by someone with write access).
            if source and not source.startswith("unknown"):
                down = guards.pin_downgrade_problems(files, base_files, source)
                if down and getattr(a, "event_path", None):
                    ok, _why = _pin_rollback(a.event_path)
                    down = [] if ok else down
                both = guards.with_problems(both, down)
        event_path = getattr(a, "event_path", None)
        if event_path is not None and not event_path.strip():
            # The workflow passes --event-path only on a pull request: empty means the payload is missing (K4).
            raise policy.PolicyError("--event-path is empty, so the pull request was not checked for skip-CI markers")
        if event_path:
            # A pull request: its title, body and commits must hold no skip-CI marker (3.3.1 K1).
            both = guards.with_problems(both, _pr_skip_ci_problems(event_path, base))
        outs = guards.split_workflow_outcome(both, _wf_baseline(base))
    except tokens.TokenRejected as exc:
        o = scanners.Outcome("ERROR", "token_rejected", detail=str(exc)[:300])
        outs = {"WF-01": o, "WF-02": o}
    except Exception as exc:  # anything unexpected: both checks stay ERROR, never PASS
        o = scanners.Outcome("ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
        outs = {"WF-01": o, "WF-02": o}
    for cid in ("WF-01", "WF-02"):
        _finish(cid, outs[cid])
    return 0


def cmd_pin_check(a):
    from . import pincheck
    return pincheck.main()


def _pin_rollback(event_path: str) -> tuple[str, str]:
    """guards.pin_rollback_allowed for this pull request's event (a read that fails: not allowed)."""
    from . import botpr
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return "", f"the pull request event could not be read ({type(exc).__name__})"
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip() or str(((event or {}).get("repository") or {}).get("full_name") or "")
    head_sha = str((((event or {}).get("pull_request") or {}).get("head") or {}).get("sha") or "")
    return guards.pin_rollback_allowed(event, guards._release_lookup(harness=False), repo,
                                       botpr.parse_agent_logins(os.environ.get("HARNESS_AGENT_LOGINS", "") + " " + os.environ.get("HARNESS_FULL_DRAFT_AUTHORS", "")), head_sha)


def _pr_skip_ci_problems(event_path: str, base: str) -> list:
    """WF-01 wf-skip-ci-marker from the pull_request event payload (GITHUB_EVENT_PATH, passed by the
    policy job on a pull request only) and the pull request's commits (base..head in this checkout).
    The title and body are untrusted: read from the JSON file, never through the shell. Anything that
    cannot be read raises, so WF-01 ends ERROR, never PASS."""
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise policy.PolicyError(f"the pull request event could not be read ({type(exc).__name__}), so skip-CI markers "
                                 "were not checked") from None
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict):
        raise policy.PolicyError("the event has no pull_request, so skip-CI markers were not checked")
    head = str((pr.get("head") or {}).get("sha") or "")
    base = base or str((pr.get("base") or {}).get("sha") or "")
    if not (_SHA40.match(head) and _SHA40.match(base)):
        raise policy.PolicyError("the pull request event names no base and head commit, so its commits were not checked "
                                 "for skip-CI markers")
    # The raw commit objects, never git log's formatted text (3.3.1 K4): a record separator in a
    # message cut the record, an encoding header re-coded %B, and author, committer and trailer
    # names were not read. Each whole object (headers and message) is scanned, never echoed.
    revs = _git("rev-list", f"{base}..{head}")
    if revs.returncode != 0:
        raise policy.PolicyError(f"the pull request's commits {base[:12]}..{head[:12]} could not be read (the job's checkout "
                                 "needs fetch-depth: 0), so they were not checked for skip-CI markers")
    commits = []
    for sha in revs.stdout.decode("ascii", errors="replace").split():
        if not _SHA40.match(sha):
            raise policy.PolicyError("git rev-list returned an unexpected line, so the commits were not checked for skip-CI markers")
        obj = _git("cat-file", "commit", sha)
        if obj.returncode != 0 or not obj.stdout:
            raise policy.PolicyError(f"commit {sha[:12]} could not be read, so it was not checked for skip-CI markers")
        commits.append((sha, _commit_object_text(obj.stdout)))
    return guards.skip_ci_problems(str(pr.get("title") or ""), str(pr.get("body") or ""), commits)


def _commit_object_text(raw: bytes) -> str:
    """A raw commit object as text to scan: decoded as UTF-8, again with NUL bytes removed (UTF-16 text
    stores ASCII with a NUL beside each byte), and the message again in the codec its encoding header
    names. Joined by newlines, so a marker in any reading is found."""
    texts = [raw.decode("utf-8", errors="replace"), raw.replace(b"\0", b"").decode("utf-8", errors="replace")]
    head, _, msg = raw.partition(b"\n\n")
    for line in head.split(b"\n"):
        if line.startswith(b"encoding "):
            try:
                texts.append(msg.decode(line[9:].strip().decode("ascii"), errors="replace"))
            except (LookupError, UnicodeError, ValueError, TypeError):
                pass   # an unknown codec: the readings above still cover its ASCII bytes
    return "\n".join(texts)


def _git_show(ref: str, rel: str) -> str | None:
    out = subprocess.run(["git", "-C", str(REPO), "show", f"{ref}:{rel}"], capture_output=True, check=False)
    return out.stdout.decode("utf-8", errors="replace") if out.returncode == 0 else None


def _base_baseline_text(name: str, base_ref: str = "") -> str | None:
    """A dated baseline file (rollout.yml baselines.<name>.file) as text. On a pull request (base_ref:
    the base commit) both rollout.yml and the baseline file are read from the base, so a pull request
    cannot baseline its own new findings (WF-02 from 3.2.0, Checkov from 3.3.1). None: no baseline,
    which is the stricter reading."""
    rollout_path = S("rollout.yml")
    if base_ref:
        # The settings folder by the path the caller names, never through a symlink (3.3.1 F-01).
        folder = _settings_rel()
        rel = "" if folder is None else ("rollout.yml" if folder == "." else f"{folder}/rollout.yml")
        text = _git_show(base_ref, rel) if rel else None
        raw = (yaml_text(text) if text else None) or {}
    else:
        raw = policy.load_yaml(rollout_path) or {}
    b = ((raw if isinstance(raw, dict) else {}).get("baselines") or {}).get(name) or {}
    rel = b.get("file") if isinstance(b, dict) else None
    if not rel:
        return None
    if base_ref:
        return _git_show(base_ref, str(rel))
    f = REPO / rel
    return f.read_text(encoding="utf-8") if f.is_file() else None


def _wf_baseline(base_ref: str = "") -> set[str]:
    """WF-02 keys from the dated baseline (rollout.yml baselines.workflows), if the repo has one,
    read from the base commit on a pull request. HX-POLICY fails when the baseline is listed but
    expired, missing or more than 90 days ahead."""
    keys = _baseline_keys("workflows", base_ref)
    if base_ref and not keys and _only_baseline_change(base_ref):
        # The first baseline (3.3.1 F-04), as for Checkov: nothing but baseline files changed.
        keys = _baseline_keys("workflows")
    return keys


def _baseline_keys(name: str, base_ref: str = "") -> set:
    """The keys of the checkov or workflows dated baseline (base commit with base_ref, else the checkout)."""
    text = _base_baseline_text(name, base_ref)
    if name == "checkov":
        return scanners.checkov_baseline_keys_text(text)
    return {str(k) for k in (json.loads(text).get("findings") or [])} if text else set()


BASELINE_NAMES = ("checkov", "semgrep", "workflows")


def _rollout_rel() -> str | None:
    folder = _settings_rel()
    return None if folder is None else ("rollout.yml" if folder == "." else f"{folder}/rollout.yml")


def _changed_since(base_ref: str) -> set:
    """The repo-relative files the pull request changes (base commit to HEAD). A diff that cannot be read
    is every file: nothing is treated as untouched (D14 windows then never apply to a pull request)."""
    out = _git("diff", "--name-only", "--no-renames", "--ignore-submodules=none", "-z", base_ref, "HEAD")
    if out.returncode != 0:
        raise policy.PolicyError(f"the pull request's changed files could not be read from {base_ref[:12]}")
    return {f for f in out.stdout.decode("utf-8", errors="replace").split("\0") if f}


def _only_baseline_change(base_ref: str) -> bool:
    """True when the pull request changes only dated baseline files (the .json files rollout.yml
    baselines.checkov, .semgrep and .workflows name inside the settings folder) and, in rollout.yml,
    only its baselines: key (3.3.1 F-04, owner default). Such a pull request
    changes no code, Bicep or workflow, so every finding it shows was on the base commit already: the
    first baseline may land through a green gate. Anything else, or anything unreadable: False."""
    out = _git("diff", "--name-only", "--no-renames", "--ignore-submodules=none", "-z", base_ref, "HEAD")
    if out.returncode != 0:
        return False
    changed = [f for f in out.stdout.decode("utf-8", errors="replace").split("\0") if f]
    roll_rel = _rollout_rel()
    if not changed or roll_rel is None:
        return False
    head_roll = yaml_text(_head_read(roll_rel) or "") or {}
    if not isinstance(head_roll, dict):
        return False
    # Only the three baseline kinds count, and only a .json file inside the settings folder: a baseline
    # entry that names a Bicep, code or workflow file must never make that file "a baseline file".
    folder = _settings_rel()
    files = set()
    roll_b = head_roll.get("baselines") if isinstance(head_roll.get("baselines"), dict) else {}
    for name in BASELINE_NAMES:
        b = roll_b.get(name)
        f = os.path.normpath(str(b["file"])) if isinstance(b, dict) and b.get("file") else ""
        if f.lower().endswith(".json") and folder not in (None, ".") and f.startswith(folder.rstrip("/") + "/") \
                and ".." not in Path(f).parts:
            files.add(f)
    for f in changed:
        if os.path.normpath(f) in files:
            continue
        if f == roll_rel:
            base_roll = yaml_text(_git_show(base_ref, roll_rel) or "")
            if isinstance(base_roll, dict) and ({k: v for k, v in base_roll.items() if k != "baselines"}
                                                == {k: v for k, v in head_roll.items() if k != "baselines"}):
                continue
        return False
    return True


def _scope_mode_changes(ref: str) -> list[str]:
    """4.0.0-beta.6: the rollout modes this pull request loosens, for the scope warning (the base mode judged
    this run). A rollout-only pull request, a tightening and a base that cannot be read get a notice instead:
    there the warning's "this run used the base commit's value" would not be true."""
    base = _base_rollout(ref)
    if base is None:
        return []
    try:
        registry = policy.load_registry(CENTRAL / "checks.yml")
        head = policy.load_rollout(S("rollout.yml"), registry=registry)   # the same registry dates as the base side
    except policy.PolicyError:
        return []       # the verdict reports the configuration error
    today = head.today()
    only = _only_rollout_change(ref)
    if base.unreadable:
        print(f"::warning title=gate scope::the base commit's rollout.yml could not be read ({base.unreadable[:200]}): "
              + ("this pull request changes only rollout.yml, so this run used its modes" if only
                 else "every failing check was judged block"))
        return []
    lines = []
    for c in registry.workflows.get("pr-gate", []):
        h = head.gate(c.id)
        m = A.rollout_change(c.id, A.base_gate(base, c.id), h, today, only)
        if not m or h.kind == "off":
            continue        # enabled: false has its own line in the verdict (GATE-7)
        text = f"rollout.yml {c.id}: {m['base']} -> {m['head']}"
        if m["applied"] == "head" and m["loosens"]:
            print(f"::notice title=gate scope::this pull request changes only rollout.yml: this run used its modes "
                  f"({text}). A code owner must review it")
        elif m["applied"] == "head":
            print(f"::notice title=gate scope::{text}: the stricter mode applies at once")
        else:
            lines.append(text)
    return lines


def cmd_scope_changes(a):
    """Display only (owner decision 2): what this pull request changes in what the gate checks. The run
    used the base commit's values; the new ones apply from the next pull request after this one merges.
    One ::warning line each, in the policy job. Never decides, always exit 0."""
    try:
        ref = _base(a.base_ref or "")
        if not ref:
            return 0
        lines = []
        state, base_app = _base_settings_raw("app.yml", ref)
        if state == "absent":
            print("::notice title=gate scope::the base commit has no harness settings folder (a first install): this run "
                  "reads app.yml from the pull request")
        elif base_app is not None:
            head_app = appcfg.read_raw(appcfg.config_file(REPO, S("app.yml").parent))
            lines += [f"app.yml {c}" for c in appcfg.scope_changes(head_app, base_app)]
        state, base_roll = _base_settings_raw("rollout.yml", ref)
        if base_roll is not None:
            head_roll = policy.load_yaml(S("rollout.yml")) or {}
            b, h = base_roll.get("timezone_offset_hours", 0), head_roll.get("timezone_offset_hours", 0)
            if b != h:
                lines.append(f"rollout.yml timezone_offset_hours: {b!r} -> {h!r}")
        lines += _scope_mode_changes(ref)
        first = _only_baseline_change(ref)
        for name in BASELINE_NAMES:
            if (_base_baseline_text(name, ref) or "") != (_base_baseline_text(name) or ""):
                if first and name in ("checkov", "workflows") and not _baseline_keys(name, ref):
                    print(f"::notice title=gate scope::the base commit has no {name} baseline and this pull request changes "
                          f"only baseline files: this run used the pull request's {name} baseline (a first baseline)")
                    continue
                lines.append(f"the dated {name} baseline (rollout.yml baselines.{name})")
        for x in lines:
            print(f"::warning title=This pull request changes what the gate checks::{x}. This run used the base "
                  "commit's value; the change applies from the next pull request after this one merges")
        if not lines:
            print("gate scope: unchanged from the base commit")
    except (policy.PolicyError, OSError, ValueError) as exc:
        print(f"::warning title=gate scope::could not compare with the base commit: {str(exc)[:300]}")
    return 0


def cmd_wf_baseline(a):
    """Write a WF-02 dated-baseline file from the workflows as they are now (harness/README.md#rollout-dates)."""
    files = guards.read_tree(REPO, ".github/workflows/*.yml") | guards.read_tree(REPO, ".github/workflows/*.yaml")
    sync = updates.sync_problems(S("updates.yml"), REPO / ".github" / "dependabot.yml")
    data = guards.wf_baseline(guards.with_dependabot_sync(guards.workflow_hardening(files), sync))
    out = Path(a.out)
    if out.exists() and a.merge:
        data["findings"] = sorted(set(json.loads(out.read_text(encoding="utf-8")).get("findings") or []) | set(data["findings"]))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(data['findings'])} WF-02 findings. Set rollout.yml baselines.workflows.file to it and an "
          f"expires date. WF-01 (gate integrity) has no baseline: fix those.")
    return 0


def _locked_rules():
    return scanners.load_locked_rules(CENTRAL / "locked-rules.yml", SETTINGS / "locked-rules.yml")


def cmd_locked_findings(a):
    """Ready-to-paste PR-02-HX suppressions.yml entries for every finding of a locked rule in a
    Semgrep JSON report (run in the repo root: the fingerprint reads each finding's lines)."""
    today = _today()
    found = scanners.locked_findings(Path(a.report), _locked_rules(), today, scanners.read_repo_file(REPO))
    if not found:
        print("# No finding of a locked rule (PR-02-HX, or a rule moving into it) in this report.")
        return 0
    expires = today + timedelta(days=policy.MAX_LIFE_DAYS["high"])
    print("# PR-02-HX suppressions: paste under `suppressions:` in .harness/suppressions.yml, then fill in reason and")
    print("# compensating_control, and have someone other than the owner approve the pull request (CODEOWNERS).")
    print("# A fix is better: each entry ends when the code on its line changes, and lasts at most 30 days (high).")
    for f in found:
        when = f" (reports to PR-02-HX from {f['blocks_from']})" if f["blocks_from"] else ""
        print(f"  # {f['rule']} ({f['class']}) at {f['path']}:{f['line']}{when}")
        print(f"  - id: PR02HX-{f['fingerprint'][:8]}")
        print("    check: PR-02-HX")
        print(f"    finding: {f['fingerprint']}")
        print("    severity: high")
        print('    reason: "TODO: why this finding is not exploitable, or why it cannot be fixed yet"')
        print('    compensating_control: "TODO: what reduces the risk until it is fixed"')
        print(f'    owner: "{a.owner}"')
        print(f'    approved_by: "{a.approver}"')
        print(f"    created: {today.isoformat()}")
        print(f"    expires: {expires.isoformat()}")
    return 0


def _tracked_files() -> list[str]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], capture_output=True, check=True).stdout.decode()
    return [f for f in out.split("\0") if f]


def cmd_shellcheck(a):
    """HX-SHELLCHECK (harness repo only): ShellCheck on the repo's shell scripts, block-new (shellscan.py)."""
    from . import shellscan
    if not paths.is_central():
        result.start(RESULTS, shellscan.CHECK_ID)
        return _finish(shellscan.CHECK_ID, scanners.Outcome("NOT_RUN", "not_central",
                                                            detail="HX-SHELLCHECK runs in the harness repo only"))
    return _with_start(shellscan.CHECK_ID,
                       lambda: shellscan.scan(REPO, HOME, a.image or shellscan.image_from_env(), _base(a.base_ref)))


def cmd_suppression_audit(a):
    """HX-SUPPRESS: scanner ignore files and other ways around a check outside suppressions.yml."""
    def run():
        files = _tracked_files()
        active = policy.load_suppressions(S("suppressions.yml"), _today()).active
        urls = {s.nuget_advisory_url for s in active if s.nuget_advisory_url}
        msbuild, analyser_files = {}, {}
        for f in files:
            low = f.lower()
            if not (low.endswith(guards.MSBUILD_FILES) or analysers.wanted(f)):
                continue
            try:
                text = (REPO / f).read_text(encoding="utf-8", errors="replace")[:500000]
            except OSError:
                continue
            if low.endswith(guards.MSBUILD_FILES):
                msbuild[f] = text
            if analysers.wanted(f):
                analyser_files[f] = text
        problems = guards.nuget_audit_problems(msbuild, urls)
        # G9 (3.3.1): a NuGet.Config that leaves NuGet Audit without vulnerability data.
        problems += guards.nuget_config_problems(_nuget_configs())
        # PR-01-CA (3.3.0): security analyser rules silenced outside suppressions.yml.
        problems += analysers.silencing_problems(analyser_files, _guard()["ca_security_rule_pattern"], analysers.exceptions(active))
        # PR-05 (3.3.0): login allowlist lines without an active PR-05 suppression (owner, reason, expiry).
        allowed = analysers.anonymous_allowed(active)
        for name, text in _anonymous_allowlists().items():
            problems += analysers.allowlist_problems(name, text, allowed)
        # PR-04-KEYS (3.3.0 final fix R1-M2): key_file_allowlist lines without an active PR-04-KEYS suppression.
        keys = policy.key_files_allowed(active)
        for entry in _guard().get("key_file_allowlist") or []:
            if str(entry).strip() not in keys:
                problems.append(f"guard.yml key_file_allowlist lets {str(entry).strip()!r} through but no active PR-04-KEYS "
                                "suppression in suppressions.yml names it (owner, reason, expiry); add one, or remove the line")
        return guards.suppression_audit(files, problems)
    return _with_start("HX-SUPPRESS", run)


def cmd_results_digest(a):
    """sha256 of one job's result files, for the job output the verdict checks (result.results_digest)."""
    if a.seal:
        print(result.seal(Path(a.dir), [c.strip() for c in a.seal.split(",") if c.strip()]))
    else:
        print(result.results_digest(Path(a.dir)))
    return 0


def cmd_semgrep_excludes(a):
    """Extra semgrep arguments: the harness's own tree is left out only in the harness repo itself."""
    print("--exclude=harness" if paths.is_central() else "")
    return 0


def cmd_semgrep_ignorefile(a):
    """Write the harness's own root .semgrepignore (over any file of the pull request). A root
    .semgrepignore turns Semgrep's default ignore list off (test/, tests/, build/, vendor/, ...), so
    every tracked C# file is scanned; this one ignores nothing (3.3.0 fix A2)."""
    target = Path(a.dir) / ".semgrepignore"
    if target.is_symlink():
        target.unlink()
    target.write_text(scanners.SEMGREP_IGNORE_TEXT, encoding="utf-8")
    return 0


def yaml_load(p: Path) -> dict:
    import yaml
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def yaml_text(text: str):
    import yaml
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


def cmd_currency(a):
    cfg = policy.load_yaml(S("estate.yml")).get("dotnet_currency") or {}
    app = _app()

    def run():
        o = dotnet_currency.run(REPO, http_json, _today(), int(cfg.get("grace_days", 0)), int(cfg.get("eol_warn_days", 60)),
                                app.global_json, app.root)
        if a.check == "PR-09" and o.status == "FAIL" and not a.changed:
            # The PR did not touch global.json: the finding is backlog, so block-new warns.
            o.backlog_findings, o.new_findings = o.new_findings, 0
        return o
    return _with_start(a.check, run)


def cmd_estate(a):
    cfg = policy.load_yaml(S("estate.yml"))
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    now = estate.now_utc()
    tiers = policy.tiers_from_env(os.environ)
    if a.scope and estate.KEV_SCOPES.get(a.check) != a.scope:
        # --scope only confirms what the id says: EST-01 is the repo's components, EST-01-ESTATE the estate's.
        want = {v: k for k, v in estate.KEV_SCOPES.items()}.get(a.scope, "EST-01 or EST-01-ESTATE")
        print(f"estate {a.check} --scope {a.scope}: the scope comes from the check id; run `estate {want}`", file=sys.stderr)
        return 3
    if a.check in estate.KEV_SCOPES:   # EST-01 (repo nightly), EST-01-ESTATE (GitHub estate nightly, 3.4.0)
        def run():
            state = json.loads(Path(a.aw_state).read_text(encoding="utf-8")) if a.aw_state and Path(a.aw_state).exists() else None
            from advisory_watch.feeds.cisa_kev import URL
            return estate.kev_sweep(estate.fetch_kev(URL), _manifest(a.manifest), state, now, cfg.get("kev") or {},
                                    scope=estate.KEV_SCOPES[a.check])
    elif a.check == "EST-07":
        def run():
            sup = policy.load_suppressions(S("suppressions.yml"), _today())
            reader = tokens.pick(os.environ, "EST-07")
            print(f"EST-07 reads alerts with {reader[0]}", file=sys.stderr)
            from advisory_watch.feeds.cisa_kev import URL
            try:
                kev = estate.fetch_kev(URL)
            except Exception as exc:  # EST-07 is ERROR kev_join_unavailable when alerts are open
                print(f"EST-07: KEV catalogue not read ({type(exc).__name__}: {exc})"[:300], file=sys.stderr)
                kev = None
            rep: dict = {}
            o = estate.github_alerts(lambda path: gh_get(path, reader), repo, tiers, now, cfg.get("github_alerts") or {},
                                     estate.suppression_claims(sup.active), gh_graphql=lambda q, v: gh_graphql(q, v, reader),
                                     kev_json=kev, report=rep, gh_pages=lambda path: gh_get_page(path, reader),
                                     kev_min_entries=int((cfg.get("kev") or {}).get("min_entries", 1000)),
                                     # D14: an agent-added code scanning job's alerts wait for its date (harness repo only);
                                     # SI-off PR-4: a new core CodeQL language's alerts wait 56 days (every repo, scan-holds.yml)
                                     scan_windows=scanholds.Windows(scanholds.load_central(CENTRAL),
                                                                    agentadded.unshared_scans(agentadded.load_central(CENTRAL), REPO)
                                                                    if paths.is_central() else None),
                                     today=_today())
            if a.alerts_out and rep:
                Path(a.alerts_out).parent.mkdir(parents=True, exist_ok=True)
                Path(a.alerts_out).write_text(json.dumps(rep, indent=1, sort_keys=True), encoding="utf-8")
            if a.pages_out:   # D5: a KEV-listed Dependabot alert pages the first night, not when overdue
                from advisory_watch.payload import run_url_from_env
                pages = estate.kev_alert_pages(rep, run_url_from_env())
                Path(a.pages_out).parent.mkdir(parents=True, exist_ok=True)
                Path(a.pages_out).write_text("".join(json.dumps(p, sort_keys=True) + "\n" for p in pages), encoding="utf-8")
            n = (rep.get("summary") or {}).get("not_yet_due_critical_high")
            if n:
                # Seen on the run page the first night; does not change the check's outcome.
                print(report.annotation("warning", f"EST-07: {n} critical, high or KEV Dependabot alert(s) open, not yet due; "
                                                   f"nearest due {rep['summary'].get('nearest_due')}", title="EST-07 not yet due"))
            return o
    elif a.check == "AW-HEARTBEAT":
        def run():
            return estate.watch_heartbeat(gh_get, repo, now, cfg.get("advisory_watch_heartbeat") or {})
    elif a.check == "AW-HEARTBEAT-ESTATE":   # 3.4.0: the estate watch, in the harness repo
        def run():
            return estate.watch_heartbeat(gh_get, repo, now, cfg.get("estate_watch_heartbeat") or {}, estate=True)
    elif a.check == "EST-05":
        def run():
            repos, problems = estate.estate_repos(cfg)
            if problems:
                return scanners.Outcome("ERROR", "configuration_error", detail="; ".join(problems))
            reader = tokens.pick(os.environ, "EST-05")
            return estate.deployed_runtime(cfg.get("deployed_runtime") or {}, az, lambda path: gh_get(path, reader), repos,
                                           _azure_creds())
    elif a.check == "EST-08":   # 3.4.0: the Entra and Activity Log exports (W-4b, W-4c real fix)
        def run():
            return estate.log_exports(cfg.get("log_exports") or {}, az, os.environ.get("AZURE_SUBSCRIPTION_ID", ""), _azure_creds())
    elif a.check == "EST-09":   # 3.4.0: every estate component a product repo lists is watched here
        def run():
            repos, problems = estate.estate_repos(cfg)
            if problems:
                return scanners.Outcome("ERROR", "configuration_error", detail="; ".join(problems))
            reader = tokens.pick(os.environ, "EST-09")
            own = _manifest(a.manifest)
            return estate.manifest_coverage(own.read_text(encoding="utf-8"), repos, lambda path: gh_get(path, reader))
    elif a.check == "HX-RELEASE":   # 3.4.0: every release tag is a reviewed main commit and an attested image
        def run():
            from . import releasecheck as rc
            git = rc.Git(REPO)
            tags = [x for x in git.run("tag", "--list", "v*").stdout.split() if x]
            main_ref = os.environ.get("HARNESS_MAIN_REF", "refs/remotes/origin/main")
            download, asset = rc.live_download(repo, None), rc.live_release_asset(repo)
            return estate.release_tags(tags, lambda tag: rc.verify(git, rc.live_gh_get, download, rc.live_run, repo, tag, main_ref,
                                                                   release_asset=asset)[0], cfg.get("hx_release") or {})
    elif a.check == "HX-VERSIONS":
        def run():
            o, rep = versions.hx_versions(REPO, repo, versions.Lookups(gh_get, http_json, gh_probe), now, cfg.get("versions") or {},
                                          tokens={k: os.environ.get(k, "") for k in tokens.READER_NAMES},
                                          updates_path=S("updates.yml"), home=HOME,
                                          harness_source=_product_source())
            if a.versions_out:
                Path(a.versions_out).parent.mkdir(parents=True, exist_ok=True)
                Path(a.versions_out).write_text(rep.to_json(), encoding="utf-8")
            return o
    elif a.check == "EST-04":
        def run():
            fc = cfg.get("fortigate_diff") or {}
            work = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "fortigate"
            work.mkdir(parents=True, exist_ok=True)
            src = estate.AzBlobSource(az, fc.get("storage_account", ""), fc.get("container", ""), fc.get("prefix", ""), work)
            # Approved FortiGate changes live with the settings (CODEOWNERS-reviewed), not in the harness.
            rel = fc.get("approved_changes_dir") or ""
            approved_dir = (REPO / rel) if rel else paths.settings_dir() / "fortigate-approved-changes"
            approved = estate.approved_change_keys(approved_dir, _today())
            return estate.fortigate_diff(fc, src, now, approved, _azure_creds())
    else:
        print(f"unknown estate check {a.check}", file=sys.stderr)
        return 3
    return _with_start(a.check, run)


def cmd_image_pins(a):
    """NAME_IMAGE=image:tag@sha256:... lines for $GITHUB_ENV, from harness/images/<tool>/Dockerfile."""
    pins = versions.image_pins(HOME / "images")
    print("\n".join(f"{k}={v}" for k, v in sorted(pins.items())))
    return 0


def cmd_image_sources(a):
    """'NAME_IMAGE <docker hub ref> <mirror ref>' per mirrored scanner image this job runs (setup-job.sh,
    mirror-scanners.yml, release.yml). The harness repo: --source, else the harness image's SOURCE,
    else this repo when it is the harness repo."""
    src = a.source or paths.source() or (os.environ.get("GITHUB_REPOSITORY", "") if paths.is_central() else "")
    base = versions.mirror_base(src)
    if not base:
        print("::warning title=harness::the harness repo is not known (no SOURCE): scanner images come from Docker Hub", file=sys.stderr)
        return 0
    for var, hub, mirror in versions.image_sources(HOME / "images", base, None if a.all else a.job, central=paths.is_central()):
        print(f"{var} {hub} {mirror}")
    return 0


def cmd_semgrep_rules(a):
    err = updates.semgrep_rules_error(updates.load_updates(S("updates.yml")))
    if err:
        print(report.annotation("error", err, title="harness configuration"))
        print(f"harness configuration error: {err}", file=sys.stderr)
        return 3
    print("semgrep_rules: live (registry packs fetched this run)")
    return 0


def cmd_token_check(a):
    """For a check that hands the token to another tool (GH-BASELINE runs repo-baseline, which calls
    `gh`): exit 1 and record ERROR with a plain message when the token secret it would use is
    refused or unusable, so the tool never runs with it. The job token is not probed (exit 0)."""
    name, tok = tokens.pick(os.environ, a.check)
    if name == tokens.JOB_TOKEN:
        print(f"{a.check}: no token secret set; using the job token", file=sys.stderr)
        return 0
    msg = ""
    try:
        code, _ = gh_probe(tok)
        if code == 401:
            msg = tokens.rejected_message(name)
    except tokens.TokenRejected:
        msg = tokens.unusable_message(name)
    except (urllib.error.URLError, TimeoutError):
        print(f"{a.check}: could not reach GitHub to probe {name}; the check runs and reports what it can", file=sys.stderr)
        return 0
    if msg:
        _finish(a.check, scanners.Outcome("ERROR", "token_rejected", detail=msg))
        return 1
    print(f"{a.check}: using {name}", file=sys.stderr)
    return 0


def cmd_automerge(a):
    """Auto-merge for one Dependabot pull request. Prints key=value lines for $GITHUB_OUTPUT.
    --config-only: just say whether any update job has auto-merge on (all off: nothing else runs)."""
    cfg = updates.load_updates(S("updates.yml"))
    if a.config_only:
        on = updates.any_enabled(cfg)
        print(f"enabled={'true' if on else 'false'}")
        print(("auto-merge is on for: " + ", ".join(f"{j.id} ({j.auto_merge})" for j in cfg.jobs if j.auto_merge != "off"))
              if on else "auto-merge is off for every update job (.harness/updates.yml; harness/config/updates.yml in the harness repo): nothing to do", file=sys.stderr)
        return 0
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    req = updates.required_checks(gh_get, repo, a.base) if repo and a.base else None
    d = updates.decide(cfg, a.author, a.ecosystem, a.directory, a.update_type, req, dependency_group=a.dependency_group,
                       updated_dependencies_json=os.environ.get("UPDATED_DEPENDENCIES_JSON", ""))
    if d.allow:
        commits = updates.pr_commits(gh_get_page, repo, a.pr) if repo and a.pr else None
        why = updates.foreign_commits(commits)
        if why:
            d = updates.Decision(False, why, d.job)
    print(f"allow={'true' if d.allow else 'false'}")
    print(f"auto-merge {'ON' if d.allow else 'not turned on'}: {d.reason}", file=sys.stderr)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"### Dependabot auto-merge: {'on' if d.allow else 'not turned on'}\n\n{d.reason}\n")
    return 0


def cmd_job_status(a):
    tiers = policy.tiers_from_env(os.environ)
    fdir = Path(a.findings) if a.findings else FINDINGS
    try:
        now, _ = _policy_now()
    except policy.PolicyError:
        now = None     # a base commit the checkout lacks: the check that read it is ERROR already
    js = A.job_status(Path(a.results), SETTINGS, a.workflow, a.event, tiers, a.check, now=now, repo_root=REPO, findings_dir=fdir,
                      central_dir=CENTRAL)
    found = {cid: result.read_findings(fdir, cid) for cid in a.check if cid in {r.check_id for r in js.rows}}
    for line in report.job_annotations(js, found, a.max_annotations):
        print(line)
    for r in js.rows:
        print(f"{r.check_id}: {r.outcome} ({r.status} {r.reason}; mode {r.mode})")
    md = report.job_markdown(js, a.job or ", ".join(a.check))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    return js.exit_code


def cmd_pr_comment(a):
    """The fix-it pull request comment (prcomment.py). Never decides the verdict."""
    from . import prcomment
    code, _, _ = prcomment.run(Path(a.verdict), CENTRAL / "fix-hints.yml", a.pr, a.author, a.head_repo,
                               out=Path(a.out) if a.out else None)
    return code


DEFAULT_BASELINES = {"semgrep": "harness/github/pr-gate/PR-02-semgrep/semgrep.baseline.json",
                     "checkov": "harness/github/pr-gate/PR-07-checkov/checkov.baseline.json"}


def resolve_path(name: str) -> Path:
    """Where a product file is, for the workflows: baseline:<name> (rollout.yml baselines), baseline.toml,
    stack-manifest.yml, or any settings file. Product settings first, then the harness default."""
    if name.startswith("baseline:"):
        key = name.split(":", 1)[1]
        b = ((policy.load_yaml(S("rollout.yml")) or {}).get("baselines") or {}).get(key) or {}
        rel = b.get("file") or DEFAULT_BASELINES.get(key)
        if not rel:
            raise policy.PolicyError(f"rollout.yml has no baselines.{key}.file")
        return REPO / rel
    if name == "baseline.toml":
        own = SETTINGS / "baseline.toml"
        return own if own.exists() else HOME / "github" / "repo-baseline" / "baseline.toml"
    if name == "stack-manifest.yml":
        return _manifest("")
    return S(name)


def cmd_path(a):
    print(resolve_path(a.name))
    return 0


def cmd_estate_switches(a):
    """est04=on|off, est05=on|off for $GITHUB_OUTPUT: the nightly names each optional step by it."""
    cfg = policy.load_yaml(S("estate.yml")) or {}
    for key, section in (("est04", "fortigate_diff"), ("est05", "deployed_runtime")):
        print(f"{key}={'on' if (cfg.get(section) or {}).get('enabled') else 'off'}")
    return 0


def _product_source() -> str:
    """The approved harness source when this run is a product repo's; '' in the harness repo itself
    (checkout or its own pull request image, which may call its workflows locally)."""
    if paths.is_central():
        return ""
    return paths.source()


def cmd_verdict_output(a):
    """The fix-it summary for the caller's "Final verdict" check (job summary and annotations). Never decides."""
    from . import prcomment
    _, notes = prcomment.check_output(Path(a.verdict), CENTRAL / "fix-hints.yml", Path(a.report) if a.report else None,
                                      head_repo=a.head_repo or "", author=a.author or "")
    for n in notes:
        print(n)
    return 0


def cmd_aggregate(a):
    tiers = policy.tiers_from_env(os.environ)
    digests = None
    if a.digest is not None:
        # One --digest JOB=VALUE per job, each from its own job output: a value can never add or
        # replace another job's entry. A repeated job is refused (result.DUPLICATE, an error).
        digests = {}
        for x in a.digest:
            job, _, value = x.partition("=")
            digests[job] = result.DUPLICATE if job in digests else value
    real_now = datetime.now(timezone.utc)
    now, moved = _policy_now(getattr(a, "base_ref", "") or "")
    if moved:
        print(f"::warning title=rollout.yml::{moved}")
    base_off, note = _base_switched_off(getattr(a, "base_ref", "") or "")
    base_roll = _base_rollout(getattr(a, "base_ref", "") or "")
    rollout_only = False
    if base_roll is not None:
        try:
            rollout_only = _only_rollout_change(_base(getattr(a, "base_ref", "") or ""))
        except policy.PolicyError:
            rollout_only = False
    if note:
        print(f"::warning title=rollout.yml::{note}")
    try:
        base_reg = _base_agent_added(getattr(a, "base_ref", "") or "")
    except policy.PolicyError as exc:
        base_reg = None
        print(f"::warning title=agent-added.yml::not compared with the base commit: {str(exc)[:200]}")
    v = A.aggregate(Path(a.results), SETTINGS, a.workflow, a.event, tiers, now=now, repo_root=REPO, central_dir=CENTRAL,
                    findings_dir=Path(a.findings) if a.findings else FINDINGS, digests=digests, draft=a.draft, light=a.draft and a.light,
                    base_switched_off=base_off, base_rollout=base_roll, base_agent_added=base_reg, rollout_only=rollout_only)
    v.generated_at = real_now.strftime("%Y-%m-%dT%H:%M:%SZ")
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "verdict.json").write_text(report.verdict_json(v), encoding="utf-8")
    md = report.markdown(v, a.dashboard_note or "")
    (out / "report.md").write_text(md, encoding="utf-8")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and not a.no_step_summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)
    for u in v.upcoming_blocks:
        print(report.annotation("warning", A.upcoming_text(u), title=f"blocks soon: {u['check_id']}"))
    return v.exit_code


def _hv(v: dict) -> str:
    """Harness version and source for dashboard rows: '3.0.0 (owner/harness)', or
    '3.0.0 (workspace)' when the harness ran from the checked-out repo. The dashboard flags any
    source that is not the central harness."""
    src = v.get("harness_source") or "workspace"
    return f"{v.get('harness_version', '')} ({src})"


def _verdict_payloads(verdict: dict, workflow: str) -> list[dict]:
    reg = policy.load_registry(CENTRAL / "checks.yml")
    run_url = notify.AWP.run_url_from_env()
    out = []
    for row in verdict.get("rows") or []:
        if row["outcome"] == "NOT_CONFIGURED":
            continue
        # Build the payload from the verdict row itself, so notify never depends on the
        # results directory still being present (and an unknown status is never a PASS).
        status = row.get("status", "")
        if row["outcome"] == "BLOCK" and status not in ("FAIL", "ERROR"):
            status = "FAIL"
        elif row["outcome"] not in ("PASS", "BASELINE") and status == "PASS":
            # 3.3.0 final fix R3-7: a raw PASS under any other outcome (ERROR for a probe run, say)
            # is sent as ERROR, so it never resolves an open alert of the same check.
            status = "ERROR"
        elif row["outcome"] == "BASELINE":
            status = "BASELINE"   # the aggregator allowed it (result.BASELINE_ALLOWED); quiet, never a pass
        elif status not in ("PASS", "FAIL", "ERROR"):
            status = "ERROR"
        r = result.Result(check_id=row["check_id"], status=status, reason=row.get("reason", ""), detail=row.get("detail", ""),
                          passed=row.get("passed", 0), total=row.get("total", 0))
        if row["outcome"] == "WARN":
            continue  # warnings live in the summary and the dashboard, not in channels
        sev = (notify.finding_severity(result.read_findings(FINDINGS, row["check_id"]))
               if row["check_id"] in notify.FINDING_SEVERITY_CHECKS else None)
        out.append(notify.payload_from_result(r, "PASS" if row["outcome"] == "PASS" else row["outcome"], reg.find(row["check_id"]), workflow, run_url,
                                              severity=sev))
    return out


def _dashboard_rows(v: dict) -> list[dict]:
    """Rows for the Azure dashboard tiles that the payload cannot carry (NOT_CONFIGURED, WARN, dates)."""
    # 3.3: warnings (schema 2 column) on each check row of a passed verdict: the number of warned
    # checks, so the dashboards can show "passed with warnings" as its own state. 0 on any other verdict.
    warn = (sum(1 for r in v.get("rows") or [] if r.get("outcome") == "WARN") if v.get("overall") == "PASS" else 0)
    extra = {"warnings": warn}
    rows = [{"RecordType": "check", "check_id": r["check_id"], "title": r["name"], "outcome": r["outcome"], "status": r["status"],
             "reason": r["reason"][:300], "mode": r["mode"], "owner": r["owner"], "new_findings": r["new_findings"],
             "backlog_findings": r["backlog_findings"], "overall": v["overall"],
             "harness_version": _hv(v), **extra} for r in v.get("rows") or []]
    rows += [{"RecordType": "warn_gate", "check_id": g["check_id"], "mode": g["mode"], "flip_date": g["flip_date"],
              "days_left": g["days_left"], "owner": g["owner"]} for g in v.get("warn_gates") or []]
    rows += [{"RecordType": "suppression_expiring", "check_id": s["check"], "suppression_id": s["id"], "finding": s["finding"],
              "expires": s["expires"], "days_left": s["days_left"], "owner": s["owner"]} for s in v.get("expiring_soon") or []]
    return rows


def _versions_rows(ver: dict) -> list[dict]:
    """Azure dashboard rows for the Versions and updates page, from HX-VERSIONS' versions.json."""
    hv = _hv({"harness_version": ver.get("harness_version", ""), "harness_source": paths.source() or "workspace"})
    rows = [{"RecordType": "version_component", "check_id": "HX-VERSIONS", "component_id": c.get("id"), "title": c.get("name"),
             "component_type": c.get("type"), "pinned": c.get("pinned"), "latest": c.get("latest"),
             "days_behind": c.get("days_behind"), "updated_by": c.get("updated_by"), "pending_pr": c.get("pending_pr"),
             "url": c.get("release_url") or None, "status": c.get("state"), "summary": str(c.get("note") or "")[:300], "harness_version": hv}
            for c in ver.get("components") or []]
    rows += [{"RecordType": "update_job", "check_id": "HX-VERSIONS", "component_id": j.get("id"), "title": j.get("name"),
              "summary": j.get("covers"), "schedule": j.get("schedule"), "last_run": j.get("last_success") or j.get("last_run"),
              "open_prs": j.get("open_prs"), "auto_merge": j.get("auto_merge"), "status": j.get("state"),
              "reason": str(j.get("note") or "")[:300], "harness_version": hv} for j in ver.get("jobs") or []]
    rows += [{"RecordType": "token_expiry", "check_id": "HX-VERSIONS", "title": t.get("name"), "expires": t.get("expires"),
              "days_left": t.get("days_left"), "status": t.get("state"), "summary": t.get("note"), "harness_version": hv}
             for t in ver.get("tokens") or []]
    return rows


# notify sends all Azure rows in one Logs Ingestion call (1 MB). A worst-case vuln_alert row is about
# 1.2 KB (test_full_batch_stays_under_the_ingestion_limit), so 500 leaves room for the other rows.
MAX_VULN_ROWS = 500


def _vuln_alert_rows(rep: dict, now: datetime | None = None) -> tuple[list[dict], str]:
    """Schema 2 vuln_alert rows, one per open Dependabot alert, from EST-07's --alerts-out JSON.

    dedup_key is EST-07:dependabot:<alert number>, stable across runs, so the overdue rules in
    harness/azure/github/alerts.bicep (overdueBase) see one item per alert. due is the end of the
    due day as a datetime: EST-07 calls an alert overdue when today is after its due date, so the
    row carries <due date + 1 day>T00:00:00Z and `due < TimeGenerated` turns true on the first run
    after the due day, the same night EST-07 fails. Suppressed alerts are state Acknowledged (the
    overdue rules only look at Open). Above MAX_VULN_ROWS the most urgent are kept (overdue, KEV,
    nearest due, oldest) and the second value says how many were left out."""
    now = now or datetime.now(timezone.utc)
    repo = str(rep.get("repository") or "") or None
    rows = []
    for r in rep.get("dependabot_alerts") or []:
        num = r.get("number")
        if not isinstance(num, int):
            continue
        due = None
        if r.get("due"):
            due = (datetime.fromisoformat(str(r["due"])[:10]) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            first = datetime.strptime(str(r.get("first_detected")), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            age = max(0, (now - first).days)
        except ValueError:
            age = None
        rows.append({"RecordType": "vuln_alert", "check_id": "EST-07", **({"repo": repo} if repo else {}),
                     "dedup_key": f"EST-07:dependabot:{num}",
                     "state": "Acknowledged" if r.get("suppressed") else "Open",
                     "severity": r.get("severity"), "kev": bool(r.get("kev")), "due": due,
                     "package": r.get("package"), "ecosystem": r.get("ecosystem") or None,
                     "ghsa": r.get("ghsa") or None, "cve": (r.get("cves") or [None])[0],
                     "scope": r.get("scope") or None, "fix_version": r.get("fixed_version"),
                     "age_days": age, "update_error": r.get("update_error"),
                     "pr_number": r.get("pr_number") if isinstance(r.get("pr_number"), int) else None,
                     "url": r.get("url")})
    rows.sort(key=lambda x: (x["state"] != "Open", not (x["due"] and x["due"] <= now.strftime("%Y-%m-%dT%H:%M:%SZ")),
                             not x["kev"], x["due"] or "9999", -(x["age_days"] or 0)))
    note = ""
    if len(rows) > MAX_VULN_ROWS:
        note = f"vuln_alert rows: sent the {MAX_VULN_ROWS} most urgent of {len(rows)} open Dependabot alerts"
        rows = rows[:MAX_VULN_ROWS]
    return rows, note


def _misconfigured_card(error: str, workflow: str) -> str:
    """One fixed Teams card when alert-routes.yml cannot be loaded (3.3.0 final fix R1-I5, R3-3):
    no route can be trusted, so nothing else is sent, but the team hears that notify is broken
    instead of nothing at all. Returns the delivery outcome (sent, failed, skipped)."""
    url = os.environ.get("TEAMS_WEBHOOK_URL", "").strip()
    if not url:
        return "skipped"
    r = result.Result(check_id="HX-POLICY", status="ERROR", reason="alert_routes_unusable",
                      detail=f"notify is misconfigured and sent nothing else: {error}"[:600])
    p = notify.payload_from_result(r, "ERROR", None, workflow or "notify", notify.AWP.run_url_from_env())
    try:
        d = notify.TeamsSink(url).send(p, "teams", "Open")
    except notify.NotifyError as exc:
        print(f"::warning::{exc}")
        return "failed"
    return d.outcome


def cmd_notify(a):
    try:
        routes = notify.load_routes(S("alert-routes.yml"))
    except policy.PolicyError as exc:
        print(f"::error title=harness::alert-routes.yml cannot be loaded; one Teams card says so, nothing else is sent: {exc}")
        print(f"misconfigured card: {_misconfigured_card(str(exc), a.workflow)}")
        raise
    payloads: list[dict] = []
    # pr-gate on main with no usable verdict: send HX-RESULTS ERROR instead of nothing (M15).
    vm = verdict_missing.synthetic_for(a.verdict, a.workflow, a.event)
    if vm is not None:
        a.verdict = a.rows_verdict = None
        payloads += _verdict_payloads(vm, a.workflow)
    if a.verdict and Path(a.verdict).exists():
        payloads += _verdict_payloads(json.loads(Path(a.verdict).read_text(encoding="utf-8")), a.workflow)
    for jl in a.payloads or []:
        p = Path(jl)
        if p.exists():
            payloads += [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]
    st = notify.NotifyState(Path(a.state) if a.state else None)
    # Dashboard rows (check, warn_gate, suppression_expiring) come from the verdict even when its
    # rows are not sent as payloads (the advisory watch sends per-advisory payloads instead).
    rows_src = a.verdict or a.rows_verdict
    rows = _dashboard_rows(json.loads(Path(rows_src).read_text(encoding="utf-8"))) if rows_src and Path(rows_src).exists() else []
    if vm is not None:
        rows = _dashboard_rows(vm)
    ver = Path(a.archive) / "versions.json"
    if ver.exists():
        rows += _versions_rows(json.loads(ver.read_text(encoding="utf-8")))
    # notify sends Azure rows only when HARNESS_AZURE_SCHEMA is at least notify.MIN_SCHEMA.
    alerts = Path(a.archive) / "dependabot-alerts.json"
    if alerts.exists():
        vrows, note = _vuln_alert_rows(json.loads(alerts.read_text(encoding="utf-8")))
        rows += vrows
        if note:
            print(f"::notice::{note}")
    # GH-ACCESS inventory rows (access_entry, existing columns only; harnesslib/access.py azure_rows).
    acc = Path(a.archive) / "access.json"
    if acc.exists():
        from . import access
        arows, note = access.azure_rows(json.loads(acc.read_text(encoding="utf-8")))
        rows += arows
        if note:
            print(f"::notice::{note}")
    # I13: open advisory items (advisory_item rows with a due), so overdueBase escalates undecided N-9
    # matches. Only the watch's own archive file; a bad file is a named ERROR, never a partial set.
    items_bad = False
    items = Path(a.archive) / "advisory-open-items.json"
    if items.exists():
        from advisory_watch.tracking import read_open_items
        try:
            rows += read_open_items(items)
        except (OSError, ValueError) as exc:
            print(f"::error::advisory_items_unreadable: {exc}"[:500])
            items_bad = True
    run = notify.notify(payloads, routes, a.workflow, a.event, Path(a.archive), st, extra_rows=rows)
    print(run.summary(len(payloads)))
    return 2 if items_bad else run.exit_code


def cmd_heartbeat(a):
    url = os.environ.get(a.url_env, "").strip()
    if not url:
        print(f"heartbeat: {a.url_env} not set; nothing sent")
        return 0
    st = notify.NotifyState(Path(a.state)) if a.state else None
    d = notify.heartbeat(url, Path(a.archive), state=st, workflow=a.workflow)
    print(f"heartbeat: {d.outcome} {d.http_status or ''} {d.error}")
    return 0 if d.outcome == "sent" else 2


def cmd_history(a):
    if not Path(a.verdict).is_file():   # the verdict job died (M15): notify already sent HX-RESULTS ERROR
        print("history: no verdict for this run; nothing appended")
        return 0
    v = json.loads(Path(a.verdict).read_text(encoding="utf-8"))
    arch = Path(a.archive)

    def jl(name):
        p = arch / name
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []
    keep = ("check_id", "source", "severity", "status", "title", "component_id", "advisory_id", "dedup_key", "page", "state", "route", "timestamp")
    rec = {"workflow": v["workflow"], "event": v["event"], "run_id": v["run_id"], "commit": v["commit"], "timestamp": v["generated_at"],
           "overall": v["overall"], "exit_code": v["exit_code"], "harness_version": _hv(v),
           "checks": [{"check_id": r["check_id"], "name": r["name"], "outcome": r["outcome"], "status": r["status"], "reason": r["reason"],
                       "owner": r["owner"], "new": r["new_findings"], "backlog": r["backlog_findings"]} for r in v["rows"]],
           "warn_gates": v["warn_gates"], "expiring_soon": v["expiring_soon"], "not_configured": v["not_configured"],
           "alerts": [{k: e.get(k) for k in keep} for e in jl("payloads.jsonl") if e.get("RecordType") != "result"],
           # Versions and updates page (HX-VERSIONS writes it in the nightly only; the dashboard
           # shows the newest record that carries it).
           **({"versions": json.loads((arch / "versions.json").read_text(encoding="utf-8"))} if (arch / "versions.json").exists() else {}),
           "deliveries": [{k: d.get(k) for k in ("dedup_key", "channel", "outcome", "http_status", "retry_count", "timestamp")} for d in jl("deliveries.jsonl")]}
    hist = report.append_history(Path(a.history), rec, a.keep_days)
    print(f"history: {len(hist)} records in {a.history}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="harnesslib")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("start"); s.add_argument("check"); s.set_defaults(fn=cmd_start)
    s = sub.add_parser("pr-class", help="PR-06: the pull request's class (prclass), read before any app code runs")
    s.set_defaults(fn=cmd_pr_class)
    s = sub.add_parser("finish"); s.add_argument("check"); s.add_argument("status"); s.add_argument("reason")
    for k in ("passed", "total", "new", "backlog"):
        s.add_argument(f"--{k}", type=int, default=0)
    s.add_argument("--detail"); s.set_defaults(fn=cmd_finish)
    s = sub.add_parser("nuget-props"); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_nuget_props)
    s = sub.add_parser("parse-dotnet"); s.add_argument("--log", required=True); s.add_argument("--exit-code", type=int, required=True)
    s.add_argument("--vulnerable", help="dotnet list package --vulnerable --include-transitive --format json output")
    s.add_argument("--only", action="append"); s.add_argument("--rename", type=lambda x: dict(p.split("=") for p in x.split(",")))
    s.add_argument("--phase", choices=("restore", "build"),
                   help="restore: PR-01 and PR-01-MED from the restore log; build: PR-01-CA from the build log")
    s.set_defaults(fn=cmd_parse_dotnet)
    s = sub.add_parser("parse-trx"); s.add_argument("--check", default="PR-06"); s.add_argument("--glob", action="append", required=True)
    s.add_argument("--expect", action="append")
    s.add_argument("--projects", choices=("security", "unit"),
                   help="also expect every test project of this kind (app.yml security_test_projects); none found is a FAIL")
    s.set_defaults(fn=cmd_parse_trx)
    s = sub.add_parser("parse-junit", help="HX-SELFTEST: pytest --junitxml files; every --expect suite must have one")
    s.add_argument("--check", default="HX-SELFTEST"); s.add_argument("--glob", action="append", required=True)
    s.add_argument("--expect", action="append")
    s.add_argument("--base-tests", default="", help="folder of the base commit's collection (<suite>.txt, <suite>.rc): "
                   "a base test still in the source that did not run fails (a pull request)")
    s.add_argument("--tree", action="append", help="SUITE=FOLDER: the suite's folder in the pull request's checkout")
    s.add_argument("--head-rev", default="", help="read the --tree folders from this commit (git show), not the work tree")
    s.add_argument("--added-list", default="", help="file of SUITE<tab>PATH lines: the test files the pull request adds")
    s.add_argument("--added-glob", action="append", help="JUnit files (<suite>.xml) of the job that ran the added test files")
    s.set_defaults(fn=cmd_parse_junit)
    s = sub.add_parser("test-projects"); s.add_argument("--kind", choices=("security", "unit"), required=True)
    s.add_argument("--from-root", action="store_true", help="paths relative to app.yml root")
    s.set_defaults(fn=cmd_test_projects)
    s = sub.add_parser("job-status", help="apply the verdict's rules to one job's checks; exit non-zero if one would block")
    s.add_argument("--check", action="append", required=True); s.add_argument("--workflow", default="pr-gate")
    s.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", "pull_request")); s.add_argument("--job")
    s.add_argument("--results", default=str(RESULTS)); s.add_argument("--findings")
    s.add_argument("--max-annotations", type=int, default=50); s.set_defaults(fn=cmd_job_status)
    s = sub.add_parser("parse-gitleaks"); s.add_argument("--report", action="append", required=True, help="mode=path")
    s.add_argument("--prep", help="the scan-prep manifest (required: without it PR-04 is ERROR)"); s.set_defaults(fn=cmd_parse_gitleaks)
    s = sub.add_parser("scan-prep", help="prepare the checkout for Gitleaks and Semgrep: neutral git attributes, UTF-16/32 "
                                         "files as UTF-8, UTF-8 copies of the range's UTF-16/32 blobs; writes a manifest")
    s.add_argument("--dir", default="."); s.add_argument("--manifest", required=True)
    s.add_argument("--range", help="the commits of the scan (Gitleaks --log-opts); a file no scanner can read blocks only "
                                   "when the range changes it")
    s.add_argument("--all-refs", action="store_true", help="the range is every commit of every branch and tag (git log --all)")
    s.add_argument("--encoded-out", help="folder for the UTF-8 copies of the range's UTF-16/32 blobs (outside the checkout)")
    s.add_argument("--scope-all", action="store_true", help="a file no scanner can read blocks wherever it is (full scan)")
    s.add_argument("--copies-out", help="change nothing in --dir: write the UTF-8 copies here (run-local.sh mounts them)")
    s.add_argument("--attributes-out", help="with --copies-out: where to write the neutral attributes file")
    s.set_defaults(fn=scanprep.cmd_scan_prep)
    s = sub.add_parser("keyfiles"); s.set_defaults(fn=cmd_keyfiles)
    s = sub.add_parser("parse-semgrep"); s.add_argument("--report", required=True); s.add_argument("--diff-aware", action="store_true")
    s.add_argument("--baseline"); s.add_argument("--prep", help="the scan-prep manifest (required: without it ERROR)")
    s.set_defaults(fn=cmd_parse_semgrep)
    s = sub.add_parser("semgrep-baseline", help="write a dated-baseline fingerprint file from a full-scan Semgrep JSON report")
    s.add_argument("--report", required=True); s.add_argument("--out", required=True)
    s.add_argument("--merge", action="store_true", help="keep the fingerprints already in --out")
    s.set_defaults(fn=cmd_semgrep_baseline)
    s = sub.add_parser("parse-checkov"); s.add_argument("--report", required=True); s.add_argument("--baseline")
    s.add_argument("--base-ref", default="", help="pull request base commit: read the dated baseline from it (else HARNESS_BASE_REF)")
    s.add_argument("--dir", help="the folder Checkov scanned (-d), for repo-relative finding paths; default app.yml infra_dir")
    s.add_argument("--harness-report", action="append", default=[],
                   help="REPORT:DIR, a Checkov report of the harness's own Bicep (DIR given to -d, empty for -f); "
                        "read in the harness repo only (4.0.0-beta.6)")
    s.set_defaults(fn=cmd_parse_checkov)
    s = sub.add_parser("checkov-canary", help="exit 3 unless every harness custom Checkov check failed on the canary")
    s.add_argument("--report", required=True); s.set_defaults(fn=cmd_checkov_canary)
    s = sub.add_parser("bicep-guard"); s.set_defaults(fn=cmd_bicep_guard)
    s = sub.add_parser("iac-scope", help="the folder Checkov scans, or none (records PR-07 for app.yml infra_dir: none)")
    s.set_defaults(fn=cmd_iac_scope)
    s = sub.add_parser("wf-guard", help="WF-01 (gate integrity) and WF-02 (workflow hygiene)")
    s.add_argument("--base-ref", default="", help="pull request base commit: read the WF-02 baseline from it")
    s.add_argument("--event-path", default=None, help="pull request only: the event payload (GITHUB_EVENT_PATH); WF-01 "
                                                    "checks its title, body and commits for skip-CI markers")
    s.set_defaults(fn=cmd_wf_guard)
    s = sub.add_parser("pin-check", help="the harness pin check (pin-check.yml, pull_request_target): no harness pin older than the base branch's")
    s.set_defaults(fn=cmd_pin_check)
    s = sub.add_parser("scope-changes", help="warn (display only) about what this pull request changes in what the gate checks")
    s.add_argument("--base-ref", default=""); s.set_defaults(fn=cmd_scope_changes)
    s = sub.add_parser("wf-baseline", help="write a WF-02 dated-baseline file from the workflows as they are now")
    s.add_argument("--out", required=True); s.add_argument("--merge", action="store_true"); s.set_defaults(fn=cmd_wf_baseline)
    s = sub.add_parser("locked-findings", help="print ready-to-paste PR-02-HX suppressions for the locked findings in a Semgrep JSON report")
    s.add_argument("report"); s.add_argument("--owner", default="[Dev lead]"); s.add_argument("--approver", default="[Security owner]")
    s.set_defaults(fn=cmd_locked_findings)
    s = sub.add_parser("suppression-audit", help="HX-SUPPRESS: scanner ignore files and NuGet Audit switched off outside suppressions.yml")
    s.set_defaults(fn=cmd_suppression_audit)
    s = sub.add_parser("shellcheck", help="HX-SHELLCHECK (harness repo only): ShellCheck on the shell scripts, new findings block")
    s.add_argument("--image", default="", help="the image that ships shellcheck [$ACTIONLINT_IMAGE]")
    s.add_argument("--base-ref", default="", help="pull request base commit: findings it already has are backlog "
                                                  "(else HARNESS_BASE_REF; none: all backlog)")
    s.set_defaults(fn=cmd_shellcheck)
    s = sub.add_parser("results-digest", help="sha256 of a job's result files (job output for the verdict)")
    s.add_argument("dir")
    s.add_argument("--seal", help="comma-separated checks: print a seal (checks:sha256) over just their files")
    s.set_defaults(fn=cmd_results_digest)
    s = sub.add_parser("semgrep-excludes", help="extra semgrep exclude arguments (the harness tree, in the harness repo only)")
    s.set_defaults(fn=cmd_semgrep_excludes)
    s = sub.add_parser("semgrep-ignorefile", help="write the harness's root .semgrepignore (no default ignore list) into --dir")
    s.add_argument("--dir", default="."); s.set_defaults(fn=cmd_semgrep_ignorefile)
    s = sub.add_parser("currency"); s.add_argument("--check", default="PR-09"); s.add_argument("--changed", action="store_true"); s.set_defaults(fn=cmd_currency)
    s = sub.add_parser("estate", help="a scheduled check by id: EST-01, EST-02 (currency), EST-07, AW-HEARTBEAT, HX-VERSIONS "
                                      "(repo nightly); EST-01-ESTATE, EST-09, HX-RELEASE, AW-HEARTBEAT-ESTATE (GitHub estate "
                                      "nightly); EST-04, EST-05, EST-08 (Azure estate nightly)")
    s.add_argument("check"); s.add_argument("--aw-state");
    s.add_argument("--scope", choices=("repo", "estate"), default="",
                   help="EST-01 and EST-01-ESTATE only: must match the id (EST-01 repo, EST-01-ESTATE estate)"); s.add_argument("--manifest", default="", help="stack manifest (default: stack-manifest.yml in the settings, else the harness's)")
    s.add_argument("--versions-out", help="HX-VERSIONS: write the component, update job and token rows here (JSON)")
    s.add_argument("--alerts-out", help="EST-07: write the per-alert rows (due date, KEV, overdue, update error) here (JSON)")
    s.add_argument("--pages-out", help="EST-07: write a page payload per KEV-listed Dependabot alert here (JSONL, for notify)")
    s.set_defaults(fn=cmd_estate)
    s = sub.add_parser("parse-dependency-review", help="PR-03 from the dependency review step (outcome; JSON outputs in env)")
    s.add_argument("--outcome", required=True); s.set_defaults(fn=cmd_parse_dependency_review)
    s = sub.add_parser("dependency-review-allow", help="GHSA ids of active PR-03 suppressions, comma-separated"); s.set_defaults(fn=cmd_dependency_review_allow)
    s = sub.add_parser("app-env", help="print APP_* lines for $GITHUB_ENV from .harness/app.yml (harness/config/app.yml in the harness repo)"); s.set_defaults(fn=cmd_app_env)
    s = sub.add_parser("image-pins", help="print NAME_IMAGE=ref for every harness/images/<tool>/Dockerfile")
    s.set_defaults(fn=cmd_image_pins)
    s = sub.add_parser("image-sources", help="print 'NAME_IMAGE hub-ref mirror-ref' for the mirrored scanner images a job runs")
    s.add_argument("--job", default=os.environ.get("GITHUB_JOB", "")); s.add_argument("--all", action="store_true")
    s.add_argument("--source", default="", help="the harness repo owner/repo (default: the harness image's SOURCE)")
    s.set_defaults(fn=cmd_image_sources)
    s = sub.add_parser("semgrep-rules", help="exit 3 with a configuration error unless updates.yml semgrep_rules is usable")
    s.set_defaults(fn=cmd_semgrep_rules)
    s = sub.add_parser("automerge", help="decide whether to turn on auto-merge for a Dependabot pull request")
    s.add_argument("--config-only", action="store_true"); s.add_argument("--author", default="")
    s.add_argument("--ecosystem", default=""); s.add_argument("--directory", default=""); s.add_argument("--update-type", default="")
    s.add_argument("--base", default="")
    s.add_argument("--pr", default="", help="pull request number: every commit must be Dependabot's own")
    s.add_argument("--dependency-group", default="", help="fetch-metadata dependency-group; the updated-dependencies-json "
                   "is read from the UPDATED_DEPENDENCIES_JSON environment variable")
    s.set_defaults(fn=cmd_automerge)
    s = sub.add_parser("token-check", help="probe the reader token a check will use; ERROR with a plain message when "
                       "GitHub rejects a token secret (exit 1), else exit 0")
    s.add_argument("--check", required=True); s.set_defaults(fn=cmd_token_check)
    s = sub.add_parser("pr-comment", help="post or update the fix-it comment on a pull request (job summary on forks)")
    s.add_argument("--verdict", required=True); s.add_argument("--pr", type=int, required=True)
    s.add_argument("--author", default=""); s.add_argument("--head-repo", default="")
    s.add_argument("--out", help="also write the rendered comment here"); s.set_defaults(fn=cmd_pr_comment)
    s = sub.add_parser("aggregate"); s.add_argument("--workflow", required=True); s.add_argument("--event", required=True)
    s.add_argument("--results", default=str(RESULTS)); s.add_argument("--out-dir", required=True); s.add_argument("--dashboard-note")
    s.add_argument("--findings", help="findings sidecar folder (display only)")
    s.add_argument("--digest", action="append",
                   help="JOB=VALUE, once per job, from that job's results-digest output: its artifact must match it")
    s.add_argument("--draft", action="store_true", help="3.2.1: a draft pull request (from the event payload): only the "
                   "quick-check jobs ran; the others show not run: draft and the verdict is never a pass")
    s.add_argument("--light", action="store_true", help="3.4.0: with --draft, a light run (base branch not in "
                   "HARNESS_GATE_BRANCHES): the skipped checks say so")
    s.add_argument("--no-step-summary", action="store_true", help="do not append the report to the job summary "
                   "(pr-gate: verdict-output writes the fix-it summary with the report under it)")
    s.add_argument("--base-ref", default="", help="pull request base commit: today's date with its rollout.yml offset "
                   "(else HARNESS_BASE_REF)")
    s.set_defaults(fn=cmd_aggregate)
    s = sub.add_parser("verdict-output", help="the fix-it summary on the verdict check run: job summary and annotations")
    s.add_argument("--verdict", required=True); s.add_argument("--report", help="report.md, shown collapsed under the summary")
    s.add_argument("--author", default=""); s.add_argument("--head-repo", default=""); s.set_defaults(fn=cmd_verdict_output)
    s = sub.add_parser("path", help="print where a product file is: baseline:<name>, baseline.toml, stack-manifest.yml "
                       "or a settings file name (product settings first, then the harness default)")
    s.add_argument("name"); s.set_defaults(fn=cmd_path)
    s = sub.add_parser("estate-switches", help="EST-04=on|off and EST-05=on|off lines (estate.yml) for step names")
    s.set_defaults(fn=cmd_estate_switches)
    s = sub.add_parser("notify"); s.add_argument("--workflow", required=True); s.add_argument("--event", required=True)
    s.add_argument("--verdict"); s.add_argument("--payloads", action="append"); s.add_argument("--archive", required=True); s.add_argument("--state")
    s.add_argument("--rows-verdict", help="verdict.json used only for dashboard rows (no payloads)")
    s.set_defaults(fn=cmd_notify)
    s = sub.add_parser("heartbeat"); s.add_argument("--url-env", default="HEARTBEAT_URL"); s.add_argument("--archive", required=True)
    s.add_argument("--state", default=""); s.add_argument("--workflow", default="")   # the record goes with the next run's batch
    s.set_defaults(fn=cmd_heartbeat)
    s = sub.add_parser("history"); s.add_argument("--verdict", required=True); s.add_argument("--archive", required=True)
    s.add_argument("--history", required=True); s.add_argument("--keep-days", type=int, default=30); s.set_defaults(fn=cmd_history)
    # 4.0.0 (F0): `self-improve <step>` and the new check commands (coverage, flaky, botpr, js-audit,
    # startup-smoke, licences, agents-md). Names, arguments and exit codes: harnesslib/selfimprove/cli.py.
    from .selfimprove import cli as si_cli
    si_cli.register_self_improve(sub)
    si_cli.register_checks(sub)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except policy.PolicyError as exc:
        print(f"harness configuration error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
