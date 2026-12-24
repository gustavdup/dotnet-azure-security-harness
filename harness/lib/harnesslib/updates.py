"""Update settings (.harness/updates.yml; harness/config/updates.yml in the harness repo):
Dependabot auto-merge and the Semgrep rule source.

Auto-merge is an option, never a default. The decision is made here, in code with tests, and
not in workflow expressions:

- only a pull request opened by Dependabot;
- only when the update job's `auto_merge` allows the update type (patch, or patch and minor);
- NEVER a semver-major update, or one whose update type is missing or unknown. A grouped pull
  request is judged by every dependency in it (fetch-metadata's updated-dependencies-json), not
  only by the aggregate update type, and a `<job>-major` group is never taken;
- NEVER the docker ecosystem (the scanner images): a new scanner can change what the gate finds;
- NEVER when any commit on the pull request is not Dependabot's own (foreign_commits): a person who
  pushes to a Dependabot branch turns auto-merge off (the workflow's disarm job), and it is not
  turned on again;
- NEVER when "Final verdict" (the caller's `verdict` job) is not a required status check on the
  base branch, because
  `gh pr merge --auto` on a branch without required checks merges at once.

The `schedule` in updates.yml is the one place the team sets how often version updates arrive.
Dependabot only reads .github/dependabot.yml, so `schedule_drift` checks that every entry there
repeats it and carries one of the agreed group shapes (expected_groups): harness jobs
`<job>-security`, `<job>-minor-patch`, `<job>-major`; app jobs from 3.2.0 split security updates
(npm: production and development) and group version updates (NuGet: ABP, Microsoft, test tools,
then the rest; majors one pull request each). WF-02 (workflow hygiene, pr-gate) and HX-VERSIONS
report the mismatches. An app entry still in the 3.1.x three-group shape (accepted in 3.2.x only)
is refused from 3.3.0 with the groups to write (REMOVED_SHAPE in the message; WF-01 reports it, so
a WF-02 baseline cannot hide it).
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .policy import PolicyError, load_yaml

AUTO_MERGE = ("off", "patch", "patch-and-minor")
HARNESS_CHANNELS = ("stable", "beta")
SEMGREP_RULES = ("live", "vendored")
NEVER_AUTO_MERGE_ECOSYSTEMS = {"docker"}
DEPENDABOT_LOGIN = "dependabot[bot]"
REQUIRED_CHECK = "Final verdict"  # the caller's `verdict` job; exact name, as GitHub matches it
INTERVALS = ("daily", "weekly", "monthly")
KINDS = ("harness", "app")
APP_VERSION_UPDATES = ("off", "weekly", "monthly")
APP_SECURITY_UPDATES = ("on", "off")
WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
# Group kinds. The group name is "<job id>-<kind>". Longest first, so "security-prod" is not read
# as "security".
GROUP_KINDS = ("security-prod", "security-dev", "security", "minor-patch", "major", "abp", "microsoft", "test-tools")
SECURITY_KINDS = ("security-prod", "security-dev", "security")
# How long a job may go without a successful Dependabot run before HX-VERSIONS fails, and how long
# an update pull request may stay open before it warns, when estate.yml does not say.
# open-pull-requests-limit for an app job with version updates on, from 3.2.0 (three people cannot
# review more). updates.yml schedule.app_open_pull_requests_limit sets it.
APP_PR_LIMIT = 3
# Daily: 4, because GitHub runs daily Dependabot jobs on weekdays only (Monday to Friday, options
# reference): on a Monday night the last run is Friday's.
RUN_LIMIT_DAYS = {"daily": 4, "weekly": 8, "monthly": 32}
PR_OPEN_WARN_DAYS = {"daily": 7, "weekly": 14, "monthly": 35}


# Dependabot's internal package manager names (run titles, branch names, fetch-metadata) that
# differ from the dependabot.yml package-ecosystem value.
ECOSYSTEM_ALIASES = {"npm-and-yarn": "npm", "go-modules": "gomod", "git-submodules": "gitsubmodule"}


def norm_ecosystem(e: str) -> str:
    """dependabot.yml says github-actions and npm; run titles and fetch-metadata say
    github_actions and npm_and_yarn."""
    e = str(e or "").strip().lower().replace("_", "-")
    return ECOSYSTEM_ALIASES.get(e, e)


def norm_dir(d: str) -> str:
    """'/.' and '/' are the root; no trailing slash."""
    d = str(d or "").strip()
    if not d.startswith("/"):
        d = "/" + d
    while True:
        if d.endswith("/."):
            d = d[:-2] or "/"
        elif len(d) > 1 and d.endswith("/"):
            d = d[:-1]
        else:
            return d


def dirs_match(have: list[str], want: list[str]) -> bool:
    """True when any directory in `have` equals or glob-matches any in `want` (either way)."""
    for h in have:
        for w in want:
            if h == w or fnmatch.fnmatchcase(h, w) or fnmatch.fnmatchcase(w, h):
                return True
    return False


@dataclass
class UpdateJob:
    id: str
    name: str
    ecosystem: str
    directories: list[str]
    auto_merge: str = "off"
    covers: str = ""
    kind: str = "harness"              # harness: always on | app: the team's own packages
    version_updates: str = "on"        # harness: on. app: off | weekly | monthly (app_version_updates)
    security_updates: str = "on"       # app_security_updates; only on is possible (see load_updates)

    @property
    def versions_on(self) -> bool:
        return self.version_updates != "off"

    def interval(self, schedule: "Schedule") -> str:
        """The Dependabot schedule interval for this job: the updates.yml schedule for harness jobs,
        app_version_updates for app jobs (the shared schedule when version updates are off)."""
        return self.version_updates if self.kind == "app" and self.versions_on else schedule.interval

    def matches(self, ecosystem: str, directories: list[str]) -> bool:
        return norm_ecosystem(ecosystem) == self.ecosystem and dirs_match([norm_dir(d) for d in directories], self.directories)


@dataclass
class Schedule:
    """updates.yml `schedule`: the one setting every dependabot.yml entry repeats."""
    interval: str = "weekly"
    day: str = "monday"
    time: str = "06:00"
    timezone: str = "UTC"
    cooldown_days: int = 7
    open_pull_requests_limit: int = 5
    # Open version update pull requests per APP job when its version updates are on. None (not set):
    # APP_PR_LIMIT (3). 3.2.x fell back to the shared open_pull_requests_limit (the 3.1.x value);
    # 3.3.0 does not.
    app_open_pull_requests_limit: int | None = None

    def app_limit(self) -> int:
        return APP_PR_LIMIT if self.app_open_pull_requests_limit is None else self.app_open_pull_requests_limit

    def run_limit_days(self) -> int:
        return RUN_LIMIT_DAYS[self.interval]

    def pr_open_warn_days(self) -> int:
        return PR_OPEN_WARN_DAYS[self.interval]


@dataclass
class UpdatesConfig:
    semgrep_rules: str = "live"
    # 4.0.0: which harness releases this repo takes. stable (default): final releases only; beta:
    # pre-releases (X.Y.Z-beta.N) as well. A beta pin on the stable channel is refused (WF-02 at
    # pull request time, HX-VERSIONS at night).
    harness_channel: str = "stable"
    jobs: list[UpdateJob] = field(default_factory=list)
    schedule: Schedule = field(default_factory=Schedule)

    def find(self, ecosystem: str, directory: str) -> UpdateJob | None:
        eco = norm_ecosystem(ecosystem)
        same = [j for j in self.jobs if j.ecosystem == eco]
        hits = [j for j in same if j.matches(eco, [directory])]
        if len(hits) == 1:
            return hits[0]
        return None


def _onoff(raw) -> str:
    """YAML 1.1 reads bare on/off as true/false."""
    if raw is True:
        return "on"
    if raw is False or raw is None:
        return "off"
    return str(raw).strip().lower()


def _auto_merge_value(raw, where: str) -> str:
    if raw is False or raw is None:  # YAML 1.1 reads a bare `off` as false
        return "off"
    v = str(raw).strip().lower()
    if v not in AUTO_MERGE:
        raise PolicyError(f"{where}: auto_merge must be one of {', '.join(AUTO_MERGE)}, not {raw!r}")
    return v


def _schedule(raw, where: str) -> Schedule:
    if raw is None:
        return Schedule()
    if not isinstance(raw, dict):
        raise PolicyError(f"{where}: schedule must be a mapping (interval, day, time, timezone)")
    d = Schedule()
    interval = str(raw.get("interval", d.interval)).strip().lower()
    if interval not in INTERVALS:
        raise PolicyError(f"{where}: schedule.interval must be one of {', '.join(INTERVALS)}, not {raw.get('interval')!r}")
    # The day is kept whatever the shared interval: an app job with app_version_updates: weekly runs
    # weekly on this day even when the shared schedule (the harness job) is daily or monthly.
    day = str(raw.get("day", d.day)).strip().lower()
    if day not in WEEKDAYS:
        raise PolicyError(f"{where}: schedule.day must be a weekday name (monday to sunday), not {raw.get('day')!r}")
    time = str(raw.get("time", d.time)).strip()
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", time):
        raise PolicyError(f"{where}: schedule.time must be HH:MM (24-hour, quoted), not {raw.get('time')!r}")
    try:
        cooldown = int(raw.get("cooldown_days", d.cooldown_days))
        limit = int(raw.get("open_pull_requests_limit", d.open_pull_requests_limit))
        app_limit = raw.get("app_open_pull_requests_limit")
        app_limit = None if app_limit is None else int(app_limit)
    except (TypeError, ValueError):
        raise PolicyError(f"{where}: schedule.cooldown_days, open_pull_requests_limit and app_open_pull_requests_limit "
                          "must be whole numbers") from None
    if cooldown < 0 or limit < 0 or (app_limit is not None and app_limit < 0):
        raise PolicyError(f"{where}: schedule.cooldown_days, open_pull_requests_limit and app_open_pull_requests_limit cannot be negative")
    return Schedule(interval=interval, day=day, time=time,
                    timezone=str(raw.get("timezone", d.timezone)).strip(), cooldown_days=cooldown, open_pull_requests_limit=limit,
                    app_open_pull_requests_limit=app_limit)


def load_updates(path: Path) -> UpdatesConfig:
    data = load_yaml(path)
    schedule = _schedule(data.get("schedule"), str(path))
    rules = str(data.get("semgrep_rules", "live")).strip().lower()
    if rules not in SEMGREP_RULES:
        raise PolicyError(f"{path}: semgrep_rules must be live or vendored, not {data.get('semgrep_rules')!r}")
    channel = str(data.get("harness_channel", "stable") or "stable").strip().lower()
    if channel not in HARNESS_CHANNELS:
        raise PolicyError(f"{path}: harness_channel must be stable or beta, not {data.get('harness_channel')!r}")
    jobs = []
    raw_jobs = data.get("jobs") or {}
    if not isinstance(raw_jobs, dict):
        raise PolicyError(f"{path}: jobs must be a mapping of job id to settings")
    for jid, j in raw_jobs.items():
        if not isinstance(j, dict) or not j.get("ecosystem") or not j.get("directories"):
            raise PolicyError(f"{path}: job {jid} needs ecosystem and directories")
        kind = str(j.get("kind", "harness")).strip().lower()
        if kind not in KINDS:
            raise PolicyError(f"{path}: job {jid}: kind must be harness or app, not {j.get('kind')!r}")
        if kind == "harness" and ("app_version_updates" in j or "app_security_updates" in j):
            raise PolicyError(f"{path}: job {jid}: app_version_updates and app_security_updates are for kind: app jobs; "
                              "harness updates are always on")
        vu = "on"
        if kind == "app":
            vu = _onoff(j.get("app_version_updates", "weekly"))  # default on (3.3.1)
            if vu not in APP_VERSION_UPDATES:
                raise PolicyError(f"{path}: job {jid}: app_version_updates must be one of {', '.join(APP_VERSION_UPDATES)}, "
                                  f"not {j.get('app_version_updates')!r}")
        su = _onoff(j.get("app_security_updates", "on")) if kind == "app" else "on"
        if su not in APP_SECURITY_UPDATES:
            raise PolicyError(f"{path}: job {jid}: app_security_updates must be on or off, not {j.get('app_security_updates')!r}")
        if su == "off":
            raise PolicyError(f"{path}: job {jid}: app_security_updates: off cannot be done per ecosystem. Dependabot "
                              "security updates are a repository setting and dependabot.yml has no per-ecosystem switch for "
                              "them (GitHub's options reference). Keep it on (one grouped pull request per ecosystem, never "
                              "auto-merged), or turn security updates off for the whole repo in harness/github/repo-baseline")
        job = UpdateJob(id=str(jid), name=str(j.get("name") or jid), ecosystem=norm_ecosystem(j["ecosystem"]),
                        directories=[norm_dir(d) for d in j["directories"]],
                        auto_merge=_auto_merge_value(j.get("auto_merge", "off"), f"{path}: job {jid}"),
                        covers=str(j.get("covers") or ""), kind=kind, version_updates=vu, security_updates=su)
        if kind == "app" and job.ecosystem in NEVER_AUTO_MERGE_ECOSYSTEMS:
            raise PolicyError(f"{path}: job {jid}: the {job.ecosystem} ecosystem holds the harness scanner images; kind must be harness")
        if job.ecosystem in NEVER_AUTO_MERGE_ECOSYSTEMS and job.auto_merge != "off":
            raise PolicyError(f"{path}: job {jid}: the {job.ecosystem} ecosystem (scanner images) is never auto-merged; "
                              "auto_merge must be off")
        jobs.append(job)
    return UpdatesConfig(semgrep_rules=rules, jobs=jobs, schedule=schedule, harness_channel=channel)


def dependabot_entries(path: Path) -> list[tuple[str, list[str]]]:
    """(ecosystem, [directories]) for every entry in .github/dependabot.yml."""
    data = load_yaml(path)
    out = []
    for u in data.get("updates") or []:
        dirs = u.get("directories") or ([u["directory"]] if u.get("directory") else [])
        out.append((norm_ecosystem(u.get("package-ecosystem", "")), [norm_dir(d) for d in dirs]))
    return out


def config_drift(cfg: UpdatesConfig, entries: list[tuple[str, list[str]]]) -> list[str]:
    """Problems when updates.yml and dependabot.yml do not describe the same update jobs."""
    problems = []
    for eco, dirs in entries:
        hits = [j for j in cfg.jobs if j.ecosystem == eco and sorted(j.directories) == sorted(dirs)]
        if not hits:
            problems.append(f"dependabot.yml entry {eco} {', '.join(dirs)} has no job in .harness/updates.yml (harness/config/updates.yml in the harness repo)")
    for j in cfg.jobs:
        if not any(eco == j.ecosystem and sorted(dirs) == sorted(j.directories) for eco, dirs in entries):
            problems.append(f"updates.yml job {j.id} ({j.ecosystem} {', '.join(j.directories)}) is not in .github/dependabot.yml")
    return problems


# Marks the problem for an app entry still in the 3.1.x group shape (guards.with_dependabot_sync
# reports it under WF-01, which has no baseline: a removed shape is a configuration error).
REMOVED_SHAPE = "the 3.1.x group shape"


def harness_groups(job_id: str) -> dict[str, dict]:
    """The harness jobs' shape: one security, one minor-and-patch and one major group. An app job in
    this shape (its 3.1.x shape) is refused with a message naming the groups to write."""
    return {
        f"{job_id}-security": {"applies-to": "security-updates", "patterns": ["*"]},
        f"{job_id}-minor-patch": {"applies-to": "version-updates", "update-types": ["minor", "patch"], "patterns": ["*"]},
        f"{job_id}-major": {"applies-to": "version-updates", "update-types": ["major"], "patterns": ["*"]},
    }


_MINOR_PATCH = ["minor", "patch"]
# Version update groups for NuGet app jobs (3.2.0). Listed before <job>-minor-patch: Dependabot puts
# a dependency in the FIRST group it matches. No major group: majors arrive one pull request each.
NUGET_VERSION_GROUPS = {
    "abp": ["Abp*"],                                  # ASP.NET Zero / ABP packages move together
    "microsoft": ["Microsoft.*", "System.*"],         # .NET and EF Core packages move together
    "test-tools": ["xunit*", "coverlet*", "Shouldly"],
}


def expected_groups(job) -> dict[str, dict]:
    """The groups a dependabot.yml entry carries for one updates.yml job (an UpdateJob, or a job id
    for the harness shape), in order. App jobs (3.2.0):
      npm:   <job>-security-prod and <job>-security-dev (dependency-type production / development),
             so a broken dev tool does not hold back a production fix; then <job>-minor-patch.
      nuget: <job>-security; <job>-abp, <job>-microsoft, <job>-test-tools, <job>-minor-patch.
      other: <job>-security, <job>-minor-patch.
    Version groups only take minor and patch: majors are not grouped (one pull request each)."""
    if isinstance(job, str) or job.kind != "app":
        return harness_groups(job if isinstance(job, str) else job.id)
    jid = job.id
    out: dict[str, dict] = {}
    if job.ecosystem == "npm":
        out[f"{jid}-security-prod"] = {"applies-to": "security-updates", "dependency-type": "production", "patterns": ["*"]}
        out[f"{jid}-security-dev"] = {"applies-to": "security-updates", "dependency-type": "development", "patterns": ["*"]}
    else:
        out[f"{jid}-security"] = {"applies-to": "security-updates", "patterns": ["*"]}
    if job.ecosystem == "nuget":
        for kind, pats in NUGET_VERSION_GROUPS.items():
            out[f"{jid}-{kind}"] = {"applies-to": "version-updates", "update-types": _MINOR_PATCH, "patterns": pats}
    out[f"{jid}-minor-patch"] = {"applies-to": "version-updates", "update-types": _MINOR_PATCH, "patterns": ["*"]}
    return out




def _norm_group(g) -> dict:
    g = dict(g or {})
    g.setdefault("applies-to", "version-updates")
    if "update-types" in g:
        g["update-types"] = sorted(str(t) for t in g["update-types"] or [])
    return g


def schedule_drift(cfg: UpdatesConfig, dependabot_yml: Path) -> list[str]:
    """Problems when a dependabot.yml entry does not repeat the updates.yml schedule or lacks its
    three groups. Each message says what to set, so the fix is one edit. App jobs: the interval is
    app_version_updates, and open-pull-requests-limit is 0 while app version updates are off."""
    data = load_yaml(dependabot_yml)
    s = cfg.schedule
    fix = ("every entry in .github/dependabot.yml repeats the `schedule` in .harness/updates.yml (harness/config/updates.yml in the harness repo); "
           "edit dependabot.yml to match (or change updates.yml if the team meant the new value)")
    problems = []
    for u in data.get("updates") or []:
        eco = norm_ecosystem(u.get("package-ecosystem", ""))
        dirs = [norm_dir(d) for d in (u.get("directories") or ([u["directory"]] if u.get("directory") else []))]
        jobs = [j for j in cfg.jobs if j.ecosystem == eco and sorted(j.directories) == sorted(dirs)]
        if not jobs:
            continue  # config_drift reports it
        job = jobs[0]
        where = f".github/dependabot.yml entry {eco} {', '.join(dirs)} (job {job.id})"
        interval = job.interval(s)
        src = (f"app_version_updates: {job.version_updates}" if job.kind == "app" and job.versions_on else "the schedule")
        want_sched = {"interval": interval, "time": s.time, "timezone": s.timezone}
        if interval == "weekly":
            want_sched["day"] = s.day
        have = u.get("schedule") or {}
        for key, want in want_sched.items():
            got = str(have.get(key, "")).strip().lower() if key in ("interval", "day") else str(have.get(key, "")).strip()
            if got != want:
                problems.append(f"{where}: schedule.{key} is {got or 'missing'}, updates.yml says {want} ({src}). "
                                f"Set `{key}: {want}`; {fix}")
        if interval != "weekly" and "day" in have:
            problems.append(f"{where}: schedule.day is set but the interval is {interval} ({src}). Remove `day`; {fix}")
        cd = (u.get("cooldown") or {}).get("default-days")
        if cd != s.cooldown_days:
            problems.append(f"{where}: cooldown.default-days is {cd if cd is not None else 'missing'}, updates.yml says "
                            f"{s.cooldown_days}. Set `default-days: {s.cooldown_days}`; {fix}")
        lim = u.get("open-pull-requests-limit")
        if not job.versions_on:
            ok_lims, why = [0], " (app_version_updates: off; 0 stops version updates, security updates still come)"
        elif job.kind == "app":
            # app_open_pull_requests_limit (3 when not set). The 3.1.x value, the shared limit, was
            # accepted in 3.2.x only and is refused from 3.3.0 (below, with the fix).
            ok_lims, why = [s.app_limit()], " (app job with version updates on)"
            if lim == s.open_pull_requests_limit and lim != s.app_limit():
                why += (f"; {lim} is the shared open_pull_requests_limit, the 3.1.x value for app jobs, accepted in "
                        f"3.2.x only and refused from 3.3.0 (or set schedule.app_open_pull_requests_limit in updates.yml)")
        else:
            ok_lims, why = [s.open_pull_requests_limit], ""
        if lim not in ok_lims:
            problems.append(f"{where}: open-pull-requests-limit is {lim if lim is not None else 'missing'}, updates.yml says "
                            f"{ok_lims[0]}{why}. Set `open-pull-requests-limit: {ok_lims[0]}`; {fix}")
        problems += _group_problems(where, job, u.get("groups") or {})
    return problems


def _group_problems(where: str, job: UpdateJob, groups: dict) -> list[str]:
    """[] when the entry's groups are exactly the expected shape (names and settings; order is not
    checked here), else what differs. Any other group is refused, so the number of pull requests
    per job stays known. An app entry in the 3.1.x shape gets one problem naming the groups to write."""
    have = {n: _norm_group(g) for n, g in groups.items()}
    want_groups = expected_groups(job)
    if have == {n: _norm_group(g) for n, g in want_groups.items()}:
        return []
    if job.kind == "app" and have == {n: _norm_group(g) for n, g in harness_groups(job.id).items()}:
        return [f"{where}: groups {', '.join(groups)} are {REMOVED_SHAPE} for app jobs, accepted in 3.2.x only and "
                f"refused from 3.3.0. Replace them with {', '.join(want_groups)}: copy this entry's `groups` from "
                f"harness/templates/dependabot/dependabot.yml (CHANGELOG 3.3.0)"]
    problems = []
    for name, want in want_groups.items():
        if name not in groups:
            problems.append(f"{where}: group {name} is missing. Add it as {json.dumps(want)} "
                            f"(harness/README.md, \"Versions and updates\")")
        elif _norm_group(groups[name]) != _norm_group(want):
            problems.append(f"{where}: group {name} is {json.dumps(groups[name])}, expected {json.dumps(want)}")
    for name in groups:
        if name not in want_groups:
            problems.append(f"{where}: group {name} is not one of {', '.join(want_groups)}. Remove it: the groups per job "
                            f"are an agreed shape, so the number of pull requests stays known")
    return problems


_HARNESS_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?(?P<ref>[^@\s'\"]+)@(?P<sha>[^\s'\"#]+)['\"]?\s*(?:#\s*(?P<comment>\S+))?", re.M)


def channel_problems(cfg: UpdatesConfig, workflows_dir: Path, source: str) -> list[str]:
    """4.0.0: a caller that pins the harness (`source`/.github/workflows/...) at a beta release
    (# vX.Y.Z-beta.N) while updates.yml harness_channel is stable. Dependabot does not propose a
    pre-release to a repo pinned at a stable release (dependabot-core git_commit_checker), so this
    is a person's pin, or a changed Dependabot: either way the stable channel refuses it."""
    from .versions import pin_channel_problem   # versions imports this module
    if not source or not Path(workflows_dir).is_dir():
        return []
    prefix = f"{source.lower()}/.github/workflows/"
    out = []
    for f in sorted(list(Path(workflows_dir).glob("*.yml")) + list(Path(workflows_dir).glob("*.yaml"))):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in _HARNESS_USES.finditer(text):
            comment = (m.group("comment") or "").strip()
            if not m.group("ref").lower().startswith(prefix) or not comment:
                continue
            why = pin_channel_problem(comment.removeprefix("v"), cfg.harness_channel)
            if why and "beta" in comment:
                out.append(f".github/workflows/{f.name}: {m.group('ref').split('/')[-1]} {why}")
    return out


def sync_problems(updates_yml: Path, dependabot_yml: Path, source: str | None = None) -> list[str]:
    """Everything that keeps the two files out of step: jobs, schedule and groups; and (4.0.0) a
    harness pin the repo's harness_channel does not take. source: the approved harness owner/repo
    (default: the SOURCE the release image carries; none in the harness repo itself)."""
    try:
        cfg = load_updates(updates_yml)
        entries = dependabot_entries(dependabot_yml)
        if source is None:
            from . import paths
            source = paths.source()
        return (config_drift(cfg, entries) + schedule_drift(cfg, dependabot_yml)
                + channel_problems(cfg, Path(dependabot_yml).parent / "workflows", source))
    except PolicyError as exc:
        return [str(exc)]


# --------------------------------------------------------------------------- manifest coverage

# Files that mean "this directory has dependencies Dependabot should update", per ecosystem.
# Docker: only the harness's own images (the scanner pins in harness/images and the harness image);
# app Dockerfiles are not checked.
MANIFESTS = {
    "npm": ("package.json", "yarn.lock", "package-lock.json", "pnpm-lock.yaml"),
    "nuget": ("*.csproj", "*.fsproj", "*.vbproj", "Directory.Packages.props", "packages.config"),
    "pip": ("requirements*.txt",),
    "docker": ("harness/images/*/Dockerfile", "harness/Dockerfile"),
}
# Never walked: generated, installed or vendored trees, and the harness's own output.
SKIP_DIRS = {".git", "node_modules", "bin", "obj", "harness-out", "harness-state", ".venv", "venv", "__pycache__",
             ".pytest_cache"}
SKIP_PATHS = ("wwwroot/lib",)


def _glob_re(pattern: str) -> re.Pattern:
    """A dependabot.yml directory or exclude-paths glob as a regex over repo paths ('/a/b').
    `**` matches any depth (also none), `*` one path segment."""
    p = "/" + pattern.strip().lstrip("/")
    out, i = "", 0
    while i < len(p):
        if p.startswith("/**/", i):
            out += "(?:/.*)?/"
            i += 4
        elif p.startswith("/**", i) and i + 3 == len(p):
            out += "(?:/.*)?"
            i += 3
        elif p.startswith("**", i):
            out += ".*"
            i += 2
        elif p[i] == "*":
            out += "[^/]*"
            i += 1
        else:
            out += re.escape(p[i])
            i += 1
    return re.compile("^" + out + "$")


def _dir_matches(pattern: str, d: str) -> bool:
    pat = norm_dir(pattern)
    if pat == d:
        return True
    # "/**/*" is documented as "the current layer and below": its regex matches the root too.
    return "*" in pat and bool(_glob_re(pat).match(d))


def find_manifests(repo: Path) -> list[tuple[str, str]]:
    """(ecosystem, repo-relative file) for every dependency manifest in the repo."""
    import os
    repo = Path(repo)
    found = []
    for root, dirs, files in os.walk(repo):
        rel_root = Path(root).relative_to(repo).as_posix()
        rel_root = "" if rel_root == "." else rel_root + "/"
        # prune skipped trees before descending (node_modules can hold tens of thousands of files)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not any(f"/{rel_root}{d}/".endswith(f"/{s}/") for s in SKIP_PATHS))
        for name in sorted(files):
            rel = rel_root + name
            for eco, pats in MANIFESTS.items():
                if any(fnmatch.fnmatchcase(rel if "/" in pat else name, pat) for pat in pats):
                    found.append((eco, rel))
                    break
    return sorted(found, key=lambda x: x[1])


_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)", re.I | re.M)


def nothing_to_update(repo: Path, job) -> bool:
    """True for a docker job whose Dockerfiles all build FROM scratch only: no image reference that
    Dependabot could update, so no run is expected (a run for it may never be logged). False when the job
    covers no Dockerfile, any other ecosystem, or any FROM names an image."""
    if job.ecosystem != "docker":
        return False
    refs, seen = [], False
    for eco, rel in find_manifests(Path(repo)):
        d = norm_dir("/" + rel.rsplit("/", 1)[0]) if "/" in rel else "/"
        if eco != "docker" or not any(_dir_matches(x, d) for x in job.directories):
            continue
        seen = True
        try:
            text = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        refs += _FROM.findall(text)
    return seen and bool(refs) and all(r.lower() == "scratch" for r in refs)


def manifest_coverage(repo: Path, dependabot_yml: Path) -> list[str]:
    """Manifests no dependabot.yml entry covers, each with the fix. An entry covers a file when its
    directory (or a glob in `directories`) matches the file's directory; nuget at a directory also
    covers every project below it (Dependabot finds them from the solution). A file that matches
    an entry's exclude-paths is a deliberate choice and is not reported."""
    data = load_yaml(dependabot_yml)
    entries = []
    for u in data.get("updates") or []:
        dirs = u.get("directories") or ([u["directory"]] if u.get("directory") else [])
        entries.append((norm_ecosystem(u.get("package-ecosystem", "")), [norm_dir(d) for d in dirs],
                        [_glob_re(x) for x in (u.get("exclude-paths") or [])]))
    problems = []
    for eco, rel in find_manifests(repo):
        d = norm_dir("/" + rel.rsplit("/", 1)[0]) if "/" in rel else "/"
        covered = False
        for e_eco, dirs, excludes in entries:
            if e_eco != eco:
                continue
            if any(rx.match("/" + rel) or rx.match(d) for rx in excludes):
                covered = True
                break
            if any(_dir_matches(x, d) or (eco == "nuget" and (x == "/" or d.startswith(x + "/"))) for x in dirs):
                covered = True
                break
        if not covered:
            problems.append(f"{rel} ({eco}) is not covered by any {eco} entry in .github/dependabot.yml, so Dependabot "
                            f"never updates it: add \"{d}\" (or a glob that matches it) to that entry's directories, "
                            "or list it under the entry's exclude-paths if it is vendored code "
                            "(harness/README.md, \"Installing the harness in your repo\")")
    return problems


def group_kind(group: str) -> str:
    """'npm-minor-patch' -> 'minor-patch', 'npm-security-prod' -> 'security-prod'; '' when the name
    is not one of the agreed groups."""
    for kind in GROUP_KINDS:
        if str(group or "").endswith("-" + kind):
            return kind
    return ""


def is_security_group(group: str) -> bool:
    return group_kind(group) in SECURITY_KINDS


def update_label(group: str) -> str:
    """The label for a Dependabot pull request, from its dependency group: security-update for a
    security group, routine-update for any other agreed group, '' for an ungrouped one (a lone
    security update cannot be told from a routine one, and calling a fix routine is worse than no
    label). The dependabot-auto-merge workflow repeats this rule in shell (no checkout there)."""
    kind = group_kind(group)
    if not kind:
        return ""
    return "security-update" if kind in SECURITY_KINDS else "routine-update"


# --------------------------------------------------------------------------- auto-merge


@dataclass
class Decision:
    allow: bool
    reason: str
    job: str = ""


def update_level(update_type: str) -> str:
    """fetch-metadata's update-type: version-update:semver-patch -> patch. Anything else -> ''."""
    t = str(update_type or "").strip().lower()
    for lvl in ("major", "minor", "patch"):
        if t == f"version-update:semver-{lvl}":
            return lvl
    return ""


def dependency_levels(updated_dependencies_json: str) -> list[str] | None:
    """Update level of every dependency in fetch-metadata's updated-dependencies-json ('' for an
    unknown one). None when the JSON is absent; ['?'] when it is unreadable."""
    raw = str(updated_dependencies_json or "").strip()
    if not raw:
        return None
    try:
        deps = json.loads(raw)
    except ValueError:
        return ["?"]
    if not isinstance(deps, list) or not deps:
        return ["?"]
    return [update_level((d or {}).get("updateType", "")) if isinstance(d, dict) else "" for d in deps]


def decide(cfg: UpdatesConfig, author: str, ecosystem: str, directory: str, update_type: str,
           required_checks: set[tuple[str, int | None]] | None, dependency_group: str = "", updated_dependencies_json: str = "") -> Decision:
    """Whether to turn on auto-merge for one Dependabot pull request. Every 'no' has a reason.

    A grouped pull request (dependency_group set) is allowed only when EVERY dependency in it is an
    allowed patch or minor update: fetch-metadata's update-type is the highest in the group, and the
    per-dependency list is checked as well, so a group with one major or one unknown update waits."""
    if author != DEPENDABOT_LOGIN:
        return Decision(False, f"not a Dependabot pull request (author {author or '?'})")
    eco = norm_ecosystem(ecosystem)
    if eco in NEVER_AUTO_MERGE_ECOSYSTEMS:
        return Decision(False, f"{eco} updates (scanner images) are never auto-merged")
    job = cfg.find(eco, directory)
    if job is None:
        return Decision(False, f"no single update job in updates.yml matches {eco} {directory or '?'}")
    if group_kind(dependency_group) == "major":
        return Decision(False, f"group {dependency_group} holds major updates; never auto-merged", job.id)
    if job.kind == "app" and is_security_group(dependency_group):
        return Decision(False, f"app security updates ({dependency_group}) are never auto-merged: a person checks the app", job.id)
    level = update_level(update_type)
    if level == "major":
        return Decision(False, "semver-major updates are never auto-merged", job.id)
    if not level:
        return Decision(False, f"update type {update_type or 'missing'!s} is not patch or minor", job.id)
    levels = dependency_levels(updated_dependencies_json)
    if dependency_group and levels is None:
        return Decision(False, f"group {dependency_group}: the list of updated dependencies is missing; refusing", job.id)
    if levels is not None:
        if "major" in levels:
            return Decision(False, "the group contains a semver-major update; never auto-merged", job.id)
        if any(lv not in ("patch", "minor") for lv in levels):
            return Decision(False, "the group contains an update whose type is not patch or minor", job.id)
        if "minor" in levels:
            level = "minor"
    allowed = {"off": set(), "patch": {"patch"}, "patch-and-minor": {"patch", "minor"}}[job.auto_merge]
    if level not in allowed:
        return Decision(False, f"job {job.id} auto_merge is {job.auto_merge}; a {level} update waits for a person", job.id)
    if required_checks is None:
        return Decision(False, "could not read the base branch rules; refusing", job.id)
    if not any(c == REQUIRED_CHECK for c, _app in required_checks):
        return Decision(False, f"'{REQUIRED_CHECK}' is not a required status check on the base branch; "
                               "auto-merge would merge without the gate", job.id)
    if not gate_required_from_actions(required_checks):
        return Decision(False, f"'{REQUIRED_CHECK}' is required on the base branch but not bound to GitHub Actions "
                               f"(app {GITHUB_ACTIONS_APP_ID}): any token that can post a status could pass it; refusing", job.id)
    return Decision(True, f"job {job.id} allows {job.auto_merge}; {level} update; merges when '{REQUIRED_CHECK}' passes", job.id)


# A Dependabot commit: author dependabot[bot], committed and signed by GitHub (committer web-flow,
# verified). A person who sets Dependabot's e-mail as the author of their own commit cannot make
# GitHub's signature, so the commit is not verified as web-flow.
DEPENDABOT_COMMITTERS = {"web-flow", DEPENDABOT_LOGIN}


def foreign_commits(commits: list | None) -> str:
    """'' when every commit of the pull request is Dependabot's own; else why auto-merge must be off.
    commits is the list from GET /repos/{repo}/pulls/{n}/commits, or None when it could not be read.
    A merge of main made with the "Update branch" button is a person's commit too: auto-merge stays
    off and a person reviews (fix-330 M5)."""
    if commits is None:
        return "could not read the pull request's commits; refusing"
    if not commits:
        return "the pull request has no commits; refusing"
    for c in commits:
        if not isinstance(c, dict):
            return "unreadable commit in the pull request; refusing"
        sha = str(c.get("sha") or "?")[:12]
        author = (c.get("author") or {}).get("login") or ""
        committer = (c.get("committer") or {}).get("login") or ""
        verified = (((c.get("commit") or {}).get("verification") or {}).get("verified")) is True
        if author != DEPENDABOT_LOGIN or committer not in DEPENDABOT_COMMITTERS or not verified:
            return (f"commit {sha} is not Dependabot's own (author {author or '?'}, committer {committer or '?'}, "
                    f"{'signed' if verified else 'not verified'}): a person's change waits for a person")
    return ""


def pr_commits(gh_get_page, repo: str, number: str) -> list | None:
    """Every commit of a pull request (paged), or None when any page could not be read."""
    out: list = []
    path: str | None = f"/repos/{repo}/pulls/{number}/commits?per_page=100"
    while path:
        code, page, path = gh_get_page(path)
        if code != 200 or not isinstance(page, list):
            return None
        out.extend(page)
    return out


# GitHub Actions' app id. "Final verdict" must be required FROM it: a check of that name bound to any
# source (or another app) can be posted by any token with statuses: write (3.3.1, R2-331-9).
GITHUB_ACTIONS_APP_ID = 15368


def required_checks(gh_get, repo: str, branch: str) -> set[tuple[str, int | None]] | None:
    """Required status checks on a branch as (context, app id), from rulesets (integration_id) and
    classic branch protection (checks[].app_id; the legacy contexts list has no app: None). An app id
    of None or -1 means any source. None when neither could be read."""
    found: set[tuple[str, int | None]] = set()
    read_any = False

    def app(v) -> int | None:
        return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None

    code, rules = gh_get(f"/repos/{repo}/rules/branches/{branch}?per_page=100")
    if code == 200 and isinstance(rules, list):
        read_any = True
        for r in rules:
            if r.get("type") == "required_status_checks":
                for c in (r.get("parameters") or {}).get("required_status_checks") or []:
                    if c.get("context"):
                        found.add((c["context"], app(c.get("integration_id"))))
    code, br = gh_get(f"/repos/{repo}/branches/{branch}")
    if code == 200 and isinstance(br, dict):
        read_any = True
        rsc = ((br.get("protection") or {}).get("required_status_checks") or {})
        checks = [c for c in rsc.get("checks") or [] if isinstance(c, dict) and c.get("context")]
        found |= {(c["context"], app(c.get("app_id"))) for c in checks}
        named = {c["context"] for c in checks}
        found |= {(c, None) for c in rsc.get("contexts") or [] if c not in named}
    return found if read_any else None


def gate_required_from_actions(required) -> bool:
    """True when "Final verdict" is required from GitHub Actions on at least one rule (every
    requirement must pass, so one bound to Actions is enough)."""
    return (REQUIRED_CHECK, GITHUB_ACTIONS_APP_ID) in required


def run_limit_days(job: UpdateJob, schedule: Schedule) -> int:
    return RUN_LIMIT_DAYS[job.interval(schedule)]


def pr_open_warn_days(job: UpdateJob, schedule: Schedule) -> int:
    return PR_OPEN_WARN_DAYS[job.interval(schedule)]


def any_enabled(cfg: UpdatesConfig) -> bool:
    return any(j.auto_merge != "off" for j in cfg.jobs)


# --------------------------------------------------------------------------- Semgrep rule source


def semgrep_rules_error(cfg: UpdatesConfig) -> str:
    """'' when the configured rule source is usable, else the configuration error to show."""
    if cfg.semgrep_rules == "vendored":
        return (".harness/updates.yml (harness/config/updates.yml in the harness repo) semgrep_rules: vendored is not implemented yet. "
                "Set it back to live (the pr-gate fetches p/csharp and p/secrets each run). See harness/README.md.")
    return ""
