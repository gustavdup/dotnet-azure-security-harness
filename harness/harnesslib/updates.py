"""Update settings (harness/config/updates.yml): Dependabot auto-merge and the Semgrep rule source.

Auto-merge is an option, never a default. The decision is made here, in code with tests, and
not in workflow expressions:

- only a pull request opened by Dependabot;
- only when the update job's `auto_merge` allows the update type (patch, or patch and minor);
- NEVER a semver-major update, or one whose update type is missing or unknown;
- NEVER the docker ecosystem (the scanner images): a new scanner can change what the gate finds;
- NEVER when `verdict` is not a required status check on the base branch, because
  `gh pr merge --auto` on a branch without required checks merges at once.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from .policy import PolicyError, load_yaml

AUTO_MERGE = ("off", "patch", "patch-and-minor")
SEMGREP_RULES = ("live", "vendored")
NEVER_AUTO_MERGE_ECOSYSTEMS = {"docker"}
DEPENDABOT_LOGIN = "dependabot[bot]"
REQUIRED_CHECK = "verdict"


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

    def matches(self, ecosystem: str, directories: list[str]) -> bool:
        return norm_ecosystem(ecosystem) == self.ecosystem and dirs_match([norm_dir(d) for d in directories], self.directories)


@dataclass
class UpdatesConfig:
    semgrep_rules: str = "live"
    jobs: list[UpdateJob] = field(default_factory=list)

    def find(self, ecosystem: str, directory: str) -> UpdateJob | None:
        eco = norm_ecosystem(ecosystem)
        same = [j for j in self.jobs if j.ecosystem == eco]
        hits = [j for j in same if j.matches(eco, [directory])]
        if len(hits) == 1:
            return hits[0]
        return None


def _auto_merge_value(raw, where: str) -> str:
    if raw is False or raw is None:  # YAML 1.1 reads a bare `off` as false
        return "off"
    v = str(raw).strip().lower()
    if v not in AUTO_MERGE:
        raise PolicyError(f"{where}: auto_merge must be one of {', '.join(AUTO_MERGE)}, not {raw!r}")
    return v


def load_updates(path: Path) -> UpdatesConfig:
    data = load_yaml(path)
    rules = str(data.get("semgrep_rules", "live")).strip().lower()
    if rules not in SEMGREP_RULES:
        raise PolicyError(f"{path}: semgrep_rules must be live or vendored, not {data.get('semgrep_rules')!r}")
    jobs = []
    raw_jobs = data.get("jobs") or {}
    if not isinstance(raw_jobs, dict):
        raise PolicyError(f"{path}: jobs must be a mapping of job id to settings")
    for jid, j in raw_jobs.items():
        if not isinstance(j, dict) or not j.get("ecosystem") or not j.get("directories"):
            raise PolicyError(f"{path}: job {jid} needs ecosystem and directories")
        job = UpdateJob(id=str(jid), name=str(j.get("name") or jid), ecosystem=norm_ecosystem(j["ecosystem"]),
                        directories=[norm_dir(d) for d in j["directories"]],
                        auto_merge=_auto_merge_value(j.get("auto_merge", "off"), f"{path}: job {jid}"),
                        covers=str(j.get("covers") or ""))
        if job.ecosystem in NEVER_AUTO_MERGE_ECOSYSTEMS and job.auto_merge != "off":
            raise PolicyError(f"{path}: job {jid}: the {job.ecosystem} ecosystem (scanner images) is never auto-merged; "
                              "auto_merge must be off")
        jobs.append(job)
    return UpdatesConfig(semgrep_rules=rules, jobs=jobs)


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
            problems.append(f"dependabot.yml entry {eco} {', '.join(dirs)} has no job in harness/config/updates.yml")
    for j in cfg.jobs:
        if not any(eco == j.ecosystem and sorted(dirs) == sorted(j.directories) for eco, dirs in entries):
            problems.append(f"updates.yml job {j.id} ({j.ecosystem} {', '.join(j.directories)}) is not in .github/dependabot.yml")
    return problems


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


def decide(cfg: UpdatesConfig, author: str, ecosystem: str, directory: str, update_type: str,
           required_checks: set[str] | None) -> Decision:
    """Whether to turn on auto-merge for one Dependabot pull request. Every 'no' has a reason."""
    if author != DEPENDABOT_LOGIN:
        return Decision(False, f"not a Dependabot pull request (author {author or '?'})")
    eco = norm_ecosystem(ecosystem)
    if eco in NEVER_AUTO_MERGE_ECOSYSTEMS:
        return Decision(False, f"{eco} updates (scanner images) are never auto-merged")
    job = cfg.find(eco, directory)
    if job is None:
        return Decision(False, f"no single update job in updates.yml matches {eco} {directory or '?'}")
    level = update_level(update_type)
    if level == "major":
        return Decision(False, "semver-major updates are never auto-merged", job.id)
    if not level:
        return Decision(False, f"update type {update_type or 'missing'!s} is not patch or minor", job.id)
    allowed = {"off": set(), "patch": {"patch"}, "patch-and-minor": {"patch", "minor"}}[job.auto_merge]
    if level not in allowed:
        return Decision(False, f"job {job.id} auto_merge is {job.auto_merge}; a {level} update waits for a person", job.id)
    if required_checks is None:
        return Decision(False, "could not read the base branch rules; refusing", job.id)
    if REQUIRED_CHECK not in required_checks:
        return Decision(False, f"'{REQUIRED_CHECK}' is not a required status check on the base branch; "
                               "auto-merge would merge without the gate", job.id)
    return Decision(True, f"job {job.id} allows {job.auto_merge}; {level} update; merges when '{REQUIRED_CHECK}' passes", job.id)


def required_checks(gh_get, repo: str, branch: str) -> set[str] | None:
    """Required status check names on a branch, from rulesets and classic branch protection.
    None when neither could be read."""
    found: set[str] = set()
    read_any = False
    code, rules = gh_get(f"/repos/{repo}/rules/branches/{branch}?per_page=100")
    if code == 200 and isinstance(rules, list):
        read_any = True
        for r in rules:
            if r.get("type") == "required_status_checks":
                for c in (r.get("parameters") or {}).get("required_status_checks") or []:
                    if c.get("context"):
                        found.add(c["context"])
    code, br = gh_get(f"/repos/{repo}/branches/{branch}")
    if code == 200 and isinstance(br, dict):
        read_any = True
        rsc = ((br.get("protection") or {}).get("required_status_checks") or {})
        found |= set(rsc.get("contexts") or [])
        found |= {c.get("context") for c in rsc.get("checks") or [] if c.get("context")}
    return found if read_any else None


def any_enabled(cfg: UpdatesConfig) -> bool:
    return any(j.auto_merge != "off" for j in cfg.jobs)


# --------------------------------------------------------------------------- Semgrep rule source


def semgrep_rules_error(cfg: UpdatesConfig) -> str:
    """'' when the configured rule source is usable, else the configuration error to show."""
    if cfg.semgrep_rules == "vendored":
        return ("harness/config/updates.yml semgrep_rules: vendored is not implemented yet. "
                "Set it back to live (the pr-gate fetches p/csharp and p/secrets each run). See harness/README.md.")
    return ""
