"""repo-baseline init: set up who reviews and who owns, for one repo, instead of hard-coding it.

Asks (or reads from an answers file with --config FILE --yes):
  dev lead and security owner      a GitHub user (@login) or an org team (@org/team)
  network owner                    optional, defaults to the security owner
  required approvals               0 to 6 (0 only for a test repo with one person)
  code owner review                CODEOWNERS binding
  last-push approval               the newest push needs someone else's approval
  prod reviewers                   users or teams for the prod environment (private repo: Enterprise)
  prevent self-review              the person who started a deploy cannot approve it
  tier, plan                       what the account has bought
  code owners (4.0.0-beta.5)       GitHub user logins, at least 1, never a bot or agent; with one owner, the
                                   fallback: the owner's bypass of the review ruleset only, or a second reviewer

Checks every user and team exists and has write access to the repo (read-only calls), then writes:
  <settings>/baseline.toml         from the shipped baseline.toml, with these values
  <settings>/owners.yml            role -> owner, used for the owner column of every check
  .github/CODEOWNERS               one marked block for .github/, the build files and the settings
                                   (replaced on re-run; lines outside it are kept), and at the very end the
                                   generated integrity block (owners.py): the code owners of the integrity and
                                   settings paths
  <settings>/rollout.yml, alert-routes.yml   role placeholders replaced, when those files exist
Then prints the plan (dry run). With --apply it runs `plan --apply` (typed confirmation, or --yes).
"""

from __future__ import annotations

import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import config as C
from . import owners as O
from . import selfimprove as SI

ROLE_DEV, ROLE_SEC, ROLE_NET = "[Dev lead]", "[Security owner]", "[Network owner]"
BEGIN = "# BEGIN harness owners (repo-baseline init; edit with init, not by hand)"
END = "# END harness owners"
OWNER_RE = re.compile(r"^@?[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[A-Za-z0-9._-]+)?$")
WRITE_PERMS = ("admin", "maintain", "write", "push")


class InitError(Exception):
    """Bad answers or a failed lookup: nothing is written (exit code 3)."""


@dataclass
class Answers:
    dev_lead: str
    security_owner: str
    network_owner: str = ""
    required_approvals: int = 1
    require_code_owner_review: bool = True
    require_last_push_approval: bool = True
    prod_reviewers: list = field(default_factory=list)
    prevent_self_review: bool = True
    tier: str = "free"
    plan: str = "team"
    test_repo: bool = False
    gate_branches: str = "main"
    # 4.0.0-beta.5 (B5E): the code owners of the integrity and settings paths (user logins), and with one owner the
    # fallback (config.FALLBACK_BYPASS or "second_reviewer:<login>"; empty: the bypass).
    code_owners: list = field(default_factory=list)
    single_owner_fallback: str = ""

    @property
    def network(self) -> str:
        return self.network_owner or self.security_owner


def norm_owner(v: str) -> str:
    v = str(v or "").strip()
    if not v:
        return ""
    if not OWNER_RE.match(v):
        raise InitError(f"{v!r} is not a GitHub login (@name) or team (@org/team)")
    return v if v.startswith("@") else "@" + v


def is_team(owner: str) -> bool:
    return "/" in owner


def from_mapping(d: dict) -> Answers:
    known = set(Answers.__dataclass_fields__)
    unknown = set(d) - known
    if unknown:
        raise InitError(f"answers: unknown keys {sorted(unknown)}")
    if not d.get("dev_lead") or not d.get("security_owner"):
        raise InitError("answers: dev_lead and security_owner are required")
    if not d.get("code_owners"):
        raise InitError("answers: code_owners is required (GitHub user logins, at least 1, never a bot or agent)")
    a = Answers(**{k: v for k, v in d.items() if k in known})
    return validate(a)


def validate(a: Answers) -> Answers:
    a.dev_lead, a.security_owner = norm_owner(a.dev_lead), norm_owner(a.security_owner)
    a.network_owner = norm_owner(a.network_owner)
    a.prod_reviewers = [norm_owner(x) for x in (a.prod_reviewers or []) if str(x).strip()]
    if a.tier not in C.TIERS:
        raise InitError(f"tier must be one of {C.TIERS}")
    if a.plan not in C.PLANS:
        raise InitError(f"plan must be one of {C.PLANS}")
    pats = C.gate_branch_patterns(str(a.gate_branches or ""))
    if not pats:
        raise InitError("gate_branches must be branch names or globs, comma separated (for example main, feature/**)")
    a.gate_branches = ", ".join(pats)
    try:
        a.required_approvals = int(a.required_approvals)
    except (TypeError, ValueError):
        raise InitError("required_approvals must be a number from 0 to 6") from None
    if not 0 <= a.required_approvals <= 6:
        raise InitError("required_approvals must be from 0 to 6")
    if a.required_approvals == 0 and not a.test_repo:
        raise InitError("required_approvals = 0 lets anyone merge unreviewed; only allowed with test_repo = true")
    if not a.require_code_owner_review and not a.test_repo:
        raise InitError("require_code_owner_review = false is below the baseline floor; only allowed with test_repo = true")
    if not a.require_last_push_approval and not a.test_repo:
        raise InitError("require_last_push_approval = false is below the baseline floor (a change pushed after the "
                        "approval merges unreviewed); only allowed with test_repo = true")
    validate_code_owners(a)
    if len(a.prod_reviewers) > C.MAX_ENV_REVIEWERS:
        raise InitError(f"at most {C.MAX_ENV_REVIEWERS} prod reviewers (GitHub limit)")
    if not a.prod_reviewers:
        # No prod reviewers ("empty for none"): prevent_self_review has nobody to apply to, and the
        # config refuses it without a reviewer. Written as false, never an error (R2-M4).
        a.prevent_self_review = False
    if a.prevent_self_review and len(a.prod_reviewers) == 1 and not is_team(a.prod_reviewers[0]):
        raise InitError("prevent_self_review with a single prod reviewer: that person could never deploy their own "
                        "change. List two people, a team, or set prevent_self_review = false")
    return a


def validate_code_owners(a: Answers) -> None:
    """Shape rules for the code owners (no network): user logins, no duplicates, never a bot or agent, at least 1;
    the fallback only with one owner."""
    raw = a.code_owners
    if isinstance(raw, str):
        raw = [x for x in re.split(r"[\s,]+", raw) if x]
    if not isinstance(raw, list) or not raw:
        raise InitError("code owners: at least one GitHub login")
    out: list[str] = []
    for x in raw:
        n = C.norm_login(x)
        if not C.LOGIN_RE.match(n):
            raise InitError(f"code owner {x!r} is not a GitHub user login (no teams: CODEOWNERS review must come from a "
                            "person)")
        if C.is_agent_login(n):
            raise InitError(f"code owner {x!r} is a bot or agent: an agent is never a code owner")
        if n not in out:
            out.append(n)
    a.code_owners = out
    fb = str(a.single_owner_fallback or "").strip()
    if len(out) == 1:
        fb = fb or C.FALLBACK_BYPASS
        if fb != C.FALLBACK_BYPASS:
            if not fb.startswith(C.FALLBACK_SECOND):
                fb = C.FALLBACK_SECOND + fb   # a bare login: the second reviewer
            sr = C.norm_login(fb[len(C.FALLBACK_SECOND):])
            if not C.LOGIN_RE.match(sr) or C.is_agent_login(sr):
                raise InitError(f"second reviewer {sr!r}: a person's GitHub login")
            if sr in out:
                raise InitError("the second reviewer must not be the code owner")
            fb = C.FALLBACK_SECOND + sr
    elif fb:
        raise InitError("single_owner_fallback is for one code owner only; with two or more there is no bypass")
    a.single_owner_fallback = fb


def agent_variable_logins(runner, owner_name: str, repo: str) -> list[str]:
    """HARNESS_AGENT_LOGINS and HARNESS_SI_WRITER_LOGINS of the repo (absent: none)."""
    out: list[str] = []
    for name in (SI.names.VAR_AGENT_LOGINS, SI.names.VAR_WRITER_LOGINS):
        r = runner.get(f"repos/{owner_name}/{repo}/actions/variables/{name}")
        if r.ok and isinstance(r.data, dict):
            out += [x.strip() for x in str(r.data.get("value") or "").split(",") if x.strip()]
    return out


def check_code_owners(runner, owner_name: str, repo: str, a: Answers) -> list[str]:
    """Each code owner (and the second reviewer): GET users/{login} is a User, not an agent login of the repo, with
    write access (else their review does not count)."""
    errors: list[str] = []
    agents = agent_variable_logins(runner, owner_name, repo)
    who = list(a.code_owners)
    if a.single_owner_fallback.startswith(C.FALLBACK_SECOND):
        who.append(a.single_owner_fallback[len(C.FALLBACK_SECOND):])
    for login in who:
        u = runner.get(f"users/{login}")
        if not u.ok or not isinstance(u.data, dict):
            errors.append(f"code owner {login}: user not found (HTTP {u.status})")
            continue
        if u.data.get("type") != "User":
            errors.append(f"code owner {login}: a {u.data.get('type') or 'non-user'} account, not a person")
            continue
        if C.is_agent_login(login, agents):
            errors.append(f"code owner {login}: listed as an agent (HARNESS_AGENT_LOGINS or HARNESS_SI_WRITER_LOGINS)")
            continue
        p = runner.get(f"repos/{owner_name}/{repo}/collaborators/{login}/permission")
        perm = str((p.data or {}).get("permission", "")) if p.ok else ""
        if perm not in WRITE_PERMS:
            errors.append(f"code owner {login}: needs write access to {owner_name}/{repo} (has {perm or 'none'})")
    return errors


# --------------------------------------------------------------------------- lookups (read only)


def check_owners(runner, owner_name: str, repo: str, a: Answers) -> tuple[list[str], list[str], str]:
    """(errors, warnings, visibility). Every user and team must exist and have write access."""
    errors, warnings = [], []
    meta = runner.get(f"repos/{owner_name}/{repo}")
    if not meta.ok:
        return [f"cannot read {owner_name}/{repo} (HTTP {meta.status})"], [], ""
    m = meta.data or {}
    org = (m.get("owner") or {}).get("type") == "Organization"
    seen = set()
    for who in [a.dev_lead, a.security_owner, a.network_owner, *a.prod_reviewers]:
        if not who or who in seen:
            continue
        seen.add(who)
        name = who[1:]
        if is_team(name):
            t_org, slug = name.split("/", 1)
            if not org or t_org.lower() != owner_name.lower():
                errors.append(f"{who}: a team must belong to the org that owns the repo ({owner_name})")
                continue
            t = runner.get(f"orgs/{t_org}/teams/{slug}")
            if not t.ok:
                errors.append(f"{who}: team not found (HTTP {t.status})")
                continue
            perms = team_repo_permissions(runner, t_org, slug, owner_name, repo)
            if not (perms.get("push") or perms.get("maintain") or perms.get("admin")):
                errors.append(f"{who}: the team has no write access to {owner_name}/{repo}; its review would not count")
            mem = runner.get(f"orgs/{t_org}/teams/{slug}/members?per_page=100")
            if mem.ok and isinstance(mem.data, list) and len(mem.data) < 2:
                warnings.append(f"{who}: fewer than two members; its only member cannot get their own change approved")
        else:
            u = runner.get(f"users/{name}")
            if not u.ok:
                errors.append(f"{who}: user not found (HTTP {u.status})")
                continue
            p = runner.get(f"repos/{owner_name}/{repo}/collaborators/{name}/permission")
            perm = str((p.data or {}).get("permission", "")) if p.ok else ""
            if perm not in WRITE_PERMS:
                errors.append(f"{who}: needs write access to {owner_name}/{repo} (has {perm or 'none'})")
    for who, role in ((a.dev_lead, "dev lead"), (a.security_owner, "security owner")):
        if who and not is_team(who[1:]) and a.require_code_owner_review and not a.test_repo:
            warnings.append(f"{role} {who} is one person: with code owner review on, their own changes to the "
                            "files they own need a second owner. A team of two or more is safer")
    errors += check_code_owners(runner, owner_name, repo, a)
    if len(a.code_owners) == 1 and a.single_owner_fallback == C.FALLBACK_BYPASS:
        warnings.append(f"one code owner ({a.code_owners[0]}): GitHub does not let an owner approve their own pull "
                        "request, so the plan gives that owner a bypass of the review ruleset only (each use listed by "
                        "verify). At hand-over: add a second owner (repo-baseline code-owners); the bypass goes")
    vis = str(m.get("visibility") or "private")
    if a.prod_reviewers and vis != "public" and a.plan != "enterprise":
        warnings.append("prod reviewers on a private repo need GitHub Enterprise; on other plans GitHub ignores them")
    return errors, warnings, vis


# --------------------------------------------------------------------------- writers


def _toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml_value(x) for x in v) + "]"
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def set_key(text: str, section: str, key: str, value, mark: str = "") -> str:
    """Replace `key = ...` inside [section] ("" = top level), keeping the file's comments."""
    lines = text.split("\n")
    cur = ""
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("[") and not s.startswith("[["):
            cur = s.strip("[]").strip()
            continue
        if cur == section and re.match(rf"^{re.escape(key)}\s*=", s):
            end = i
            rhs = s.split("=", 1)[1].split("#", 1)[0].strip()
            if rhs.startswith("[") and "]" not in rhs:   # a multi-line array: replace through its "]"
                while end + 1 < len(lines) and not lines[end].split("#", 1)[0].rstrip().endswith("]"):
                    end += 1
            lines[i:end + 1] = [f"{key} = {_toml_value(value)}" + (f"  # {mark}" if mark else "")]
            return "\n".join(lines)
    raise InitError(f"baseline template has no {section + '.' if section else ''}{key}")


def upsert_key(text: str, section: str, key: str, value) -> str:
    """set_key, but a missing key is added at the end of its table and a missing table at the end of the file.
    Every other line is kept (design-for-upstream rule 7: a seed file is never rebuilt wholesale)."""
    try:
        return set_key(text, section, key, value)
    except InitError:
        pass
    line = f"{key} = {_toml_value(value)}"
    lines = text.rstrip("\n").split("\n")
    start = next((i for i, ln in enumerate(lines) if ln.strip() == f"[{section}]"), None)
    if start is None:
        return "\n".join(lines + ["", f"[{section}]", line]) + "\n"
    end = start + 1
    while end < len(lines) and not (lines[end].strip().startswith("[") and "=" not in lines[end]):
        end += 1
    while end - 1 > start and not lines[end - 1].strip():
        end -= 1
    lines[end:end] = [line]
    return "\n".join(lines) + "\n"


def set_code_owners(repo_root: Path, settings_rel: str, owners, fallback: str = "") -> list[Path]:
    """`repo-baseline code-owners` (the upgrade step, review MF-3): add or update only [code_owners] in the existing
    <settings>/baseline.toml and only the generated block in .github/CODEOWNERS. Nothing else is touched."""
    settings_rel = settings_rel.strip("/") or ".harness"
    bfile = repo_root / settings_rel / "baseline.toml"
    if not bfile.is_file():
        raise InitError(f"{bfile} does not exist: run repo-baseline init first")
    a = Answers(dev_lead="@x", security_owner="@x", code_owners=owners, single_owner_fallback=fallback)
    validate_code_owners(a)
    old = bfile.read_text(encoding="utf-8")
    t = upsert_key(old, "code_owners", "owners", list(a.code_owners))
    t = upsert_key(t, "code_owners", "single_owner_fallback", a.single_owner_fallback)
    try:
        cfg = C.parse_config(tomllib.loads(t))
    except (C.ConfigError, tomllib.TOMLDecodeError) as exc:
        raise InitError(f"the updated baseline would not load: {exc}") from None
    out = []
    if t != old:
        bfile.write_text(t, encoding="utf-8")
        out.append(bfile)
    co = repo_root / ".github" / "CODEOWNERS"
    co_old = co.read_text(encoding="utf-8") if co.exists() else ""
    co_new = O.merge(co_old, O.integrity_block(cfg))
    if co_new != co_old:
        co.parent.mkdir(parents=True, exist_ok=True)
        co.write_text(co_new, encoding="utf-8")
        out.append(co)
    return out


def harness_pattern(source: str) -> str:
    """The allowed-actions pattern for the harness's reusable workflows (owner/repo)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", source or ""):
        raise InitError(f"harness source must be owner/repo, not {source!r} (--harness-source)")
    return f"{source}/.github/workflows/*@*"


def _array(text: str, section: str, key: str) -> list:
    data = tomllib.loads(text)
    for part in [p for p in section.split(".") if p]:
        data = data.get(part, {})
    return list(data.get(key) or [])


def baseline_text(template: str, a: Answers, visibility: str, settings_rel: str, harness_source: str = "") -> str:
    mark = "TEST REPO" if a.test_repo else ""
    users = [x[1:] for x in a.prod_reviewers if not is_team(x[1:])]
    teams = [x[1:].split("/", 1)[1] for x in a.prod_reviewers if is_team(x[1:])]
    t = template
    t = set_key(t, "", "tier", a.tier)
    t = set_key(t, "", "plan", a.plan)
    t = set_key(t, "", "expected_visibility", visibility or "private", mark if visibility == "public" else "")
    t = set_key(t, "", "config_path_in_repo", f"{settings_rel}/baseline.toml")
    # Empty: codeowners.floor checks the folder holding config_path_in_repo (R2-I1). Never the
    # harness repo's own harness/config.
    t = set_key(t, "", "settings_path_in_repo", "")
    t = set_key(t, "harness_variables", "gate_branches", a.gate_branches)
    t = set_key(t, "branch_ruleset", "required_approvals", a.required_approvals, mark)
    t = set_key(t, "branch_ruleset", "require_last_push_approval", a.require_last_push_approval, mark)
    t = set_key(t, "branch_ruleset", "require_code_owner_review", a.require_code_owner_review, mark)
    if a.test_repo and (a.required_approvals < 1 or not a.require_code_owner_review
                        or not a.require_last_push_approval):
        # The only escape from the approvals floor; verify reports it NOT_CONFIGURED, never PASS.
        t = t.replace(f"require_code_owner_review = {_toml_value(a.require_code_owner_review)}  # {mark}",
                      f"require_code_owner_review = {_toml_value(a.require_code_owner_review)}  # {mark}\n"
                      "single_maintainer = true  # TEST REPO\n"
                      'single_maintainer_reason = "test repo with one maintainer, who cannot approve their own '
                      'pull requests"', 1)
    t = set_key(t, "environments.prod", "required_reviewers", users, mark)
    t = set_key(t, "environments.prod", "reviewer_teams", teams)
    t = set_key(t, "environments.prod", "prevent_self_review", a.prevent_self_review, mark)
    owners = sorted({a.dev_lead, a.security_owner})
    t = set_key(t, "codeowners", "owners", owners, mark)
    t = set_key(t, "code_owners", "owners", list(a.code_owners))
    t = set_key(t, "code_owners", "single_owner_fallback", a.single_owner_fallback)
    t = set_key(t, "codeowners", "paths", ["/.github/", *BUILD_FILE_PATTERNS, *HOOK_PATTERNS, f"/{settings_rel}/",
                                           *(p for p, _ in SI.AGENT_LOCKED_PATTERNS)])
    if harness_source:
        # allowed_actions "selected" also governs reusable workflows: without this the callers fail.
        pats = _array(t, "actions", "patterns_allowed")
        want = harness_pattern(harness_source)
        if want not in pats:
            t = set_key(t, "actions", "patterns_allowed", pats + [want])
    return t


def owners_yml(a: Answers, existing: str = "") -> str:
    """owners.yml with the three roles. Every other top-level block of an existing file (routes:, read by
    self-improvement routing) is kept as it was, so re-running init never drops it."""
    return "\n".join([
        "# Who owns what in this repo. Written by repo-baseline init (init --rebuild writes it again).",
        "# The harness shows these in place of the role names in checks, gates and alert routes.",
        "version: 1",
        "owners:",
        f'  "{ROLE_DEV}": "{a.dev_lead}"',
        f'  "{ROLE_SEC}": "{a.security_owner}"',
        f'  "{ROLE_NET}": "{a.network}"',
    ]) + "\n" + kept_blocks(existing)


_TOP_KEY = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*):")
OWNERS_YML_OWN_KEYS = ("version", "owners")


def kept_blocks(existing: str) -> str:
    """The top-level blocks of an owners.yml other than version: and owners: (with the comment lines
    right above each), verbatim, so init's rewrite keeps them."""
    out: list[str] = []
    pending: list[str] = []   # comments and blank lines not yet known to belong to a kept block
    keep = False
    for line in (existing or "").splitlines():
        m = _TOP_KEY.match(line)
        if m:
            keep = m.group(1) not in OWNERS_YML_OWN_KEYS
            if keep:
                out += pending
            pending = []
            if keep:
                out.append(line)
        elif not line.strip() or line.startswith("#"):
            pending.append(line)
        elif keep:
            out += pending
            pending = []
            out.append(line)
        else:
            pending = []
    text = "\n".join(out).strip("\n")
    return ("\n" + text + "\n") if text else ""


# Files that MSBuild, NuGet and the dotnet CLI pick up on their own during restore and build, so
# they control what PR-01 and PR-01-CA trust (restore-time MSBuild code). Unanchored: the tools
# look for them in every folder from a project up to the repo root. CODEOWNERS is case-sensitive,
# so the three casings NuGet probes on Linux are listed.
BUILD_FILE_PATTERNS = (
    "Directory.Build.props",
    "Directory.Build.targets",
    "Directory.Build.rsp",
    "Directory.Packages.props",
    "global.json",
    "NuGet.Config",
    "NuGet.config",
    "nuget.config",
    "**/*.props",
    "**/*.targets",
)

# The solution decides which projects the gate restores, audits, analyses and tests (3.3.1, G4): a
# project left out of it is not scanned. Unanchored, like the build files.
SOLUTION_PATTERNS = ("*.sln", "*.slnx")

# PR-06-SEC's default project name patterns (harness/lib/harnesslib/app.py), used when app.yml does
# not set security_test_projects.
DEFAULT_SECURITY_TEST_PROJECTS = ("*.SecurityTests", "*.ProductionExposureTests")
_SEC_TEST_SAFE = re.compile(r"[A-Za-z0-9_.*?-]+")

# The local secret hook (harness/bin/install-hooks.sh): it runs on every developer's machine on each
# commit, and its Gitleaks config decides what the hook lets through.
HOOK_PATTERNS = ("/.githooks/",)


# The media type that makes GET orgs/{org}/teams/{slug}/repos/{owner}/{repo} return the repository
# with the team's permissions (with the default type GitHub answers 204 and no body).
TEAM_REPO_MEDIA_TYPE = "application/vnd.github.v3.repository+json"


def team_repo_permissions(runner, org: str, slug: str, owner: str, repo: str) -> dict:
    """The team's permissions on owner/repo ({} when it has none or they cannot be read)."""
    r = runner.get(f"orgs/{org}/teams/{slug}/repos/{owner}/{repo}", accept=TEAM_REPO_MEDIA_TYPE)
    if r.ok and isinstance(r.data, dict) and r.data.get("permissions"):
        return r.data["permissions"]
    if r.status == 204 or (r.ok and not r.data):
        # Access exists but the role was not returned: read it from the team's repository list.
        lst = runner.get(f"orgs/{org}/teams/{slug}/repos?per_page=100")
        if lst.ok and isinstance(lst.data, list):
            for x in lst.data:
                if str(x.get("full_name", "")).lower() == f"{owner}/{repo}".lower():
                    return x.get("permissions") or {}
    return {}


_ALLOWLIST_LINE = re.compile(r"^anonymous_allowlist_file:\s*(\"[^\"]*\"|'[^']*'|[^#]*?)\s*(#.*)?$")


def anonymous_allowlist(repo_root: Path, settings_rel: str) -> str:
    """The anonymous-endpoint allowlist named in <settings>/app.yml (PR-05 drops every method listed
    there), as a repo-relative path, or "" when none is set. A path that is not a plain relative
    path is refused: it would go into CODEOWNERS."""
    f = repo_root / settings_rel / "app.yml"
    if not f.is_file():
        return ""
    for ln in f.read_text(encoding="utf-8").splitlines():
        m = _ALLOWLIST_LINE.match(ln)
        if m:
            raw = m.group(1).strip("'\"")
            if not raw:
                return ""
            path = raw[2:] if raw.startswith("./") else raw
            if path.startswith("/") or ".." in path.split("/") or not re.fullmatch(r"[A-Za-z0-9_./-]+", path):
                raise InitError(f"{f}: anonymous_allowlist_file must be a plain repo-relative path, not {raw!r}")
            return path
    return ""


def security_test_projects(repo_root: Path, settings_rel: str) -> list[str]:
    """PR-06-SEC's project name patterns from <settings>/app.yml (security_test_projects), or the
    harness defaults when the file or the key is absent. Block list (`- "x"`) or flow list (`["x"]`).
    A pattern with any character outside letters, digits, `_.-*?` is refused: it goes into CODEOWNERS."""
    f = repo_root / settings_rel / "app.yml"
    if not f.is_file():
        return list(DEFAULT_SECURITY_TEST_PROJECTS)
    lines = f.read_text(encoding="utf-8").splitlines()
    found: list[str] | None = None
    for i, ln in enumerate(lines):
        m = re.match(r"^security_test_projects:\s*(.*?)\s*(#.*)?$", ln)
        if not m:
            continue
        found = []
        if m.group(1).startswith("["):
            found = [x.strip().strip("'\"") for x in m.group(1).strip("[]").split(",") if x.strip()]
        else:
            for nxt in lines[i + 1:]:
                if not nxt.strip() or nxt.lstrip().startswith("#"):
                    continue
                im = re.match(r"^\s+-\s*(\"[^\"]*\"|'[^']*'|[^#\s]+)\s*(#.*)?$", nxt)
                if not im:
                    break
                found.append(im.group(1).strip("'\""))
        break
    if not found:
        return list(DEFAULT_SECURITY_TEST_PROJECTS)
    for pat in found:
        if not _SEC_TEST_SAFE.fullmatch(pat):
            raise InitError(f"{f}: security_test_projects pattern {pat!r} has characters CODEOWNERS cannot take")
    return found


def codeowners_block(a: Answers, settings_rel: str, allowlist: str = "",
                     sec_tests: list[str] | tuple[str, ...] = DEFAULT_SECURITY_TEST_PROJECTS) -> str:
    both = " ".join(sorted({a.dev_lead, a.security_owner}))
    # The security owner alone owns the files that decide what the gate accepts (suppressions,
    # rollout, alert routes, owners, baseline, baselines), so their review is required, not one of
    # two. A security owner who is one person then cannot merge their own change to these files:
    # use a team of two or more.
    sec = a.security_owner
    rows = [
        ("/.github/", a.dev_lead if a.dev_lead == a.security_owner else both),
        *[(p, both) for p in BUILD_FILE_PATTERNS],
        *[(p, both) for p in HOOK_PATTERNS],
        *[(p, both) for p in SOLUTION_PATTERNS],
        # 3.3.1 (G6, decision 3): a deleted or weakened security test is a security change, so the
        # security owner alone owns the security test projects (folder and project file).
        *[x for pat in sec_tests for x in ((f"**/{pat}/", sec), (f"**/{pat}.csproj", sec))],
        (f"/{settings_rel}/", a.dev_lead),
        *[(f"/{settings_rel}/{n}", sec) for n in C.SETTINGS_FILES],
        (f"/{settings_rel}/owners.yml", sec),
        (f"/{settings_rel}/baseline.toml", sec),
        (f"/{settings_rel}/baselines/", sec),
        # M33: PR-05 drops every method listed in the anonymous-endpoint allowlist, so a new line
        # there is an exception like a suppression: the security owner reviews it.
        *([(f"/{allowlist}", sec)] if allowlist else []),
        # 4.0.0 (B1): the agent-locked paths outside /.github/ and the settings folder (HX-BOTPR refuses
        # an agent's change to them; a code owner reviews a person's).
        *[(p, sec if who == "sec" else both) for p, who in SI.AGENT_LOCKED_PATTERNS],
    ]
    body = [BEGIN, "# Later lines win in CODEOWNERS, so this block stays last."]
    body += [f"{p:<40} {o}" for p, o in rows[:1]]
    body.append("# Build files: restore and build run them before PR-01 and PR-01-CA are recorded.")
    body += [f"{p:<40} {o}" for p, o in rows[1:1 + len(BUILD_FILE_PATTERNS)]]
    body.append("# Project files are not owned by default (most pull requests touch one). Uncomment to own them too.")
    body.append(f"# {'**/*.csproj':<38} {both}")
    hooks_end = 1 + len(BUILD_FILE_PATTERNS) + len(HOOK_PATTERNS)
    body.append("# Local secret hook: runs on every developer's machine on each commit.")
    body += [f"{p:<40} {o}" for p, o in rows[1 + len(BUILD_FILE_PATTERNS):hooks_end]]
    sln_end = hooks_end + len(SOLUTION_PATTERNS)
    body.append("# Solution: decides which projects the gate restores, audits, analyses and tests.")
    body += [f"{p:<40} {o}" for p, o in rows[hooks_end:sln_end]]
    tests_end = sln_end + 2 * len(sec_tests)
    body.append("# Security test projects (app.yml security_test_projects): PR-06-SEC runs them.")
    body += [f"{p:<40} {o}" for p, o in rows[sln_end:tests_end]]
    agents_start = len(rows) - len(SI.AGENT_LOCKED_PATTERNS)
    body.append("# Harness settings")
    body += [f"{p:<40} {o}" for p, o in rows[tests_end:agents_start]]
    body.append("# Agent-locked: agent instructions, .claude/, git attributes, local actions, scanner ignore files.")
    body += [f"{p:<40} {o}" for p, o in rows[agents_start:]]
    return "\n".join(body + [END]) + "\n"


def merge_codeowners(existing: str, block: str) -> str:
    if BEGIN in existing and END in existing:
        pre, rest = existing.split(BEGIN, 1)
        post = rest.split(END, 1)[1].lstrip("\n")
        return pre.rstrip("\n") + ("\n\n" if pre.strip() else "") + block + (("\n" + post) if post.strip() else "")
    return (existing.rstrip("\n") + "\n\n" if existing.strip() else "") + block


def lines_after_block(existing: str) -> list[str]:
    """Owner lines after the harness block. CODEOWNERS uses the last matching line, so these can
    override the block's owners. The generated integrity block (always last) is not counted."""
    pre, _blk, post = O.split(existing)
    existing = pre + post
    if END not in existing:
        return []
    return [ln for ln in existing.split(END, 1)[1].splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


def replace_roles(text: str, a: Answers) -> str:
    for role, who in ((ROLE_DEV, a.dev_lead), (ROLE_SEC, a.security_owner), (ROLE_NET, a.network)):
        text = text.replace(role, who)
    return text


def write_all(repo_root: Path, settings_rel: str, template: str, a: Answers, visibility: str,
              harness_source: str = "") -> list[Path]:
    allow = anonymous_allowlist(repo_root, settings_rel)   # refuses a bad path before anything is written
    sec_tests = security_test_projects(repo_root, settings_rel)   # same: refuses a bad pattern first
    settings = repo_root / settings_rel
    settings.mkdir(parents=True, exist_ok=True)
    out = []
    bt = baseline_text(template, a, visibility, settings_rel, harness_source)
    try:
        C.parse_config(tomllib.loads(bt))
    except (C.ConfigError, tomllib.TOMLDecodeError) as exc:
        raise InitError(f"the written baseline would not load: {exc}") from None
    (settings / "baseline.toml").write_text(bt, encoding="utf-8")
    out.append(settings / "baseline.toml")
    ofile = settings / "owners.yml"
    ofile.write_text(owners_yml(a, ofile.read_text(encoding="utf-8") if ofile.exists() else ""), encoding="utf-8")
    out.append(settings / "owners.yml")
    co = repo_root / ".github" / "CODEOWNERS"
    co.parent.mkdir(parents=True, exist_ok=True)
    after = lines_after_block(co.read_text(encoding="utf-8")) if co.exists() else []
    if after:
        print(f"WARNING: {co} has {len(after)} owner line(s) after the harness block; later lines win in "
              f"CODEOWNERS, so they can override it: {'; '.join(after[:5])}", file=sys.stderr)
    merged = merge_codeowners(co.read_text(encoding="utf-8") if co.exists() else "", codeowners_block(a, settings_rel, allow, sec_tests))
    # 4.0.0-beta.5 (B5E): the generated integrity block, always last (later lines win).
    merged = O.merge(merged, O.integrity_block(C.parse_config(tomllib.loads(bt))))
    co.write_text(merged, encoding="utf-8")
    out.append(co)
    for name in ("rollout.yml", "alert-routes.yml"):
        f = settings / name
        if f.exists():
            new = replace_roles(f.read_text(encoding="utf-8"), a)
            f.write_text(new, encoding="utf-8")
            out.append(f)
    return out


# --------------------------------------------------------------------------- interactive


def _ask(prompt: str, default: str = "", inp=input) -> str:
    v = inp(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    return v or default


def _yes(prompt: str, default: bool, inp=input) -> bool:
    v = _ask(prompt + " (y/n)", "y" if default else "n", inp).lower()
    return v.startswith("y")


def ask(inp=input) -> Answers:
    print("Owners: a GitHub user (@login) or an org team (@org/team). Teams of two or more are safer.")
    dev = _ask("Dev lead", "", inp)
    sec = _ask("Security owner", dev, inp)
    net = _ask("Network owner (FortiGate alerts)", sec, inp)
    appr = _ask("Required approvals per pull request (1 for a team of three)", "1", inp)
    cor = _yes("Require code owner review (CODEOWNERS binding)", True, inp)
    lpa = _yes("Require approval of the most recent push by someone else", True, inp)
    print("Prod deploy reviewers. On a private repo GitHub honours these only on Enterprise.")
    prod = [x for x in re.split(r"[\s,]+", _ask("Prod reviewers (space separated, empty for none)", "", inp)) if x]
    psr = _yes("Prevent self-review of deploys", True, inp)
    tier = _ask("Tier: free or ghas (Secret Protection and Code Security bought)", "free", inp)
    plan = _ask("GitHub plan: free, pro, team or enterprise", "team", inp)
    test = _yes("Is this a TEST repo (allows 0 approvals; marks values # TEST REPO)", False, inp)
    gate = _ask("The light check (secrets etc.) runs on every pull request. Which branches also get the full gate? "
                "(default: main)", "main", inp)
    first = dev[1:] if dev.startswith("@") and "/" not in dev else (dev if "/" not in dev else "")
    owners = [x for x in re.split(r"[\s,]+", _ask("Code owners (GitHub logins, at least 1; they own the integrity and "
                                                  "settings paths; never a bot or agent)", first, inp)) if x]
    fallback = ""
    if len(owners) == 1:
        print("One code owner: GitHub does not let an owner approve their own pull request. Choose a fallback:")
        print(f"  bypass  the owner alone may bypass the review ruleset (never the required checks), each use listed")
        print("  <login> a second reviewer, named on the integrity paths too (no bypass)")
        v = _ask("Fallback", "bypass", inp)
        fallback = C.FALLBACK_BYPASS if v.strip().lower() == "bypass" else v
    return validate(Answers(dev, sec, net, appr, cor, lpa, prod, psr, tier, plan, test, gate, owners, fallback))


def load_answers(path: Path) -> Answers:
    try:
        return from_mapping(tomllib.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise InitError(f"answers file {path}: {exc}") from None


def summary(a: Answers) -> str:
    return "\n".join([
        f"  dev lead            {a.dev_lead}",
        f"  security owner      {a.security_owner}",
        f"  network owner       {a.network}",
        f"  approvals           {a.required_approvals}",
        f"  code owner review   {a.require_code_owner_review}",
        f"  last-push approval  {a.require_last_push_approval}",
        f"  prod reviewers      {' '.join(a.prod_reviewers) or 'none'}",
        f"  prevent self-review {a.prevent_self_review}",
        f"  tier / plan         {a.tier} / {a.plan}",
        f"  test repo           {a.test_repo}",
        f"  full gate branches  {a.gate_branches} (and the default branch; the light check on every pull request)",
        f"  code owners         {' '.join(a.code_owners)}" + (f" (one owner: {a.single_owner_fallback})"
                                                              if a.single_owner_fallback else ""),
    ])


def install_hooks(harness_dir: Path, repo_root: Path) -> bool:
    """3.4.0: write the local secret hook into the product repo (harness/bin/install-hooks.sh
    --msbuild): .githooks/ and the Directory.Build.targets import, for the onboarding pull request.
    Never blocks: a clone with its own hook or core.hooksPath is left alone (the script says so), a
    developer without Gitleaks gets a hint and the commit goes through, and --no-verify works. A
    failure here prints a warning and init carries on. Returns True when the script ran cleanly."""
    import subprocess
    script = Path(harness_dir) / "bin" / "install-hooks.sh"
    if not script.is_file():
        print(f"WARNING: local secret hook not written ({script} missing); run harness/bin/install-hooks.sh "
              "--target . --msbuild from the harness release tree", file=sys.stderr)
        return False
    p = subprocess.run(["sh", str(script), "--target", str(repo_root), "--msbuild"], capture_output=True, text=True)
    sys.stdout.write(p.stdout)
    if p.returncode != 0:
        print(f"WARNING: local secret hook not written: {p.stderr.strip() or 'install-hooks.sh failed'}. "
              "Nothing else depends on it; run harness/bin/install-hooks.sh --target . --msbuild later.",
              file=sys.stderr)
        return False
    return True


def harness_source_from(tree: Path) -> str:
    """owner/repo of the harness release checkout init runs from (its origin remote); '' if unknown."""
    import subprocess
    try:
        url = subprocess.run(["git", "-C", str(tree), "remote", "get-url", "origin"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", url)
    return m.group(1) if m else ""


# The callers' trigger lines for the default branch, as in harness/templates/caller/*.yml.
CALLER_BRANCH_LINE = re.compile(r"^(?P<lead>\s*branches:\s*)\[[^\]\n]*\](?P<mark>\s*# your default branch\b.*)$", re.M)
BRANCH_CALLERS = ("pr-gate.yml", "codeql.yml", "dependabot-auto-merge.yml")


def default_branch(runner, owner_name: str, repo: str) -> str:
    """The repo's default branch from GitHub; '' if it cannot be read."""
    meta = runner.get(f"repos/{owner_name}/{repo}")
    return str((meta.data or {}).get("default_branch") or "") if meta.ok else ""


def set_caller_branches(repo_root: Path, branch: str) -> tuple[list[Path], list[str]]:
    """Point the copied callers' marked `branches:` lines at the default branch. Returns (files
    changed, callers still to copy). A branch name that needs YAML quoting is written quoted."""
    changed, missing = [], []
    value = branch if re.fullmatch(r"[A-Za-z0-9._/-]+", branch) else '"' + branch.replace('"', '\\"') + '"'
    for name in BRANCH_CALLERS:
        f = Path(repo_root) / ".github" / "workflows" / name
        if not f.is_file():
            missing.append(name)
            continue
        text = f.read_text(encoding="utf-8")
        new = CALLER_BRANCH_LINE.sub(lambda m: f"{m.group('lead')}[{value}]{m.group('mark')}", text)
        if new != text:
            f.write_text(new, encoding="utf-8")
            changed.append(f)
    return changed, missing


def run(owner: str, repo: str, repo_root: Path, settings_rel: str, template_path: Path, runner,
        answers: Answers | None, yes: bool, inp=input, harness_source: str = "",
        rebuild: bool = False) -> tuple[int, Path | None]:
    """Returns (exit code, path of the written baseline.toml or None)."""
    settings_rel = settings_rel.strip("/") or ".harness"
    existing = repo_root / settings_rel / "baseline.toml"
    if existing.is_file() and not rebuild:
        # Design-for-upstream rule 7 (review MF-3): the team's baseline.toml is never rebuilt wholesale by default.
        raise InitError(f"{existing} exists: init would rebuild it from the template and drop your other edits. To "
                        "add the code owners only, run: repo-baseline code-owners --owners LOGIN[,LOGIN] (the upgrade "
                        "step). To start again from the template on purpose, pass --rebuild")
    if answers is None:
        if not sys.stdin.isatty():
            raise InitError("no terminal: pass --config ANSWERS.toml --yes")
        answers = ask(inp)
    errors, warnings, vis = check_owners(runner, owner, repo, answers)
    print(f"repo-baseline init for {owner}/{repo} ({vis or 'unknown visibility'}):")
    print(summary(answers))
    for w in warnings:
        print(f"WARNING: {w}")
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        print("Nothing was written.", file=sys.stderr)
        return 3, None
    if not yes:
        if not sys.stdin.isatty() or not _yes(f"Write these into {repo_root}", True, inp):
            print("Nothing was written.")
            return 3, None
    if harness_source:
        print(f"harness workflows allowed: {harness_pattern(harness_source)}")
    for p in write_all(repo_root, settings_rel, Path(template_path).read_text(encoding="utf-8"), answers, vis,
                       harness_source):
        print(f"wrote {p}")
    branch = default_branch(runner, owner, repo)
    if branch:
        changed, missing = set_caller_branches(repo_root, branch)
        for p in changed:
            print(f"wrote {p} (branches: [{branch}], the default branch)")
        if missing:
            print(f"default branch: {branch}. When you copy {', '.join(missing)} from harness/templates/caller/, set "
                  f"its `branches: [main]` lines to [{branch}].")
    else:
        print("WARNING: could not read the default branch; check the callers' `branches:` lines by hand.")
    return 0, repo_root / settings_rel / "baseline.toml"
