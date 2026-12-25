"""Install or upgrade the harness callers in a product repo (4.0.0).

  python3.12 harness/bin/install-callers --repo-dir /path/to/APP [--version X.Y.Z] [--source OWNER/REPO]
                                      [--self-improve] [--replace-source OLD_OWNER/OLD_REPO] [--apply]

Run it from the harness release you install: a clone checked out at the release tag
(`git clone --branch vX.Y.Z https://github.com/OWNER/REPO`), or the released image. For each caller
in harness/templates/caller/ it writes `<repo-dir>/.github/workflows/<name>.yml` with every
`uses:` line of the harness pinned as `OWNER/REPO/.github/workflows/<name>.yml@<release commit> # vX.Y.Z`.

- The harness owner/repo: --source, else the release's harness/SOURCE file, else the `origin`
  remote of the clone this runs from (a github.com URL).
- The version: --version, else harness/VERSION of this tree. In a clone the commit is the tag's
  commit (`refs/tags/vX.Y.Z^{commit}`) and the clone must be checked out at it, so the callers come
  from that release; elsewhere the tag is read from GitHub. A version without a tag is refused.
- A caller the repo does not have yet is copied from the template (`self-improve.yml` only with
  --self-improve); its `branches: [...] # your default branch` lines take the branch the repo's
  other callers already name. A caller the repo has is re-pinned, and in a caller of the gate the
  `verdict` job is written as the release's template has it (WF-01 and the pin check accept only that
  job, so a team edit there has no use; review r13 C1). The rest of the file is the team's, and the
  command says when it differs from the new template so you can compare.
- A `uses:` line that names another harness repo is left alone and reported (`other`), unless that
  repo is given with --replace-source (for example after the harness repo was renamed or moved). When
  no caller calls this harness and at least one calls another, nothing is written and the run is
  refused with that hint: the repo would not have moved.
- A workflow file with another name that calls a harness workflow (a caller the team renamed) is
  re-pinned where it is, and the template it stands for is not added beside it.
- A beta version (vX.Y.Z-beta.N) also writes `harness_channel: beta` into .harness/updates.yml.
- Then it prints the repo-baseline command that adds the harness to the repo's allowed actions
  (`repo-baseline init` for a new repo; for a repo that has .harness/baseline.toml, what to add).

Dry run by default: it prints what it would change and writes nothing. --apply writes the files;
nothing is committed or pushed (open a pull request with the change). Once that change is committed,
running it again changes nothing (before the commit it is refused for uncommitted changes). Refused: a target folder that is not a git checkout or has uncommitted changes, an unknown
version, a clone not at that version. Exit codes: 0 done (or nothing to do), 1 refused, 2 could not
read the release from GitHub, 3 configuration problem.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import versions as V

OPTIONAL = ("self-improve.yml", "self-improve-pr.yml")   # self-improvement: both callers together
_SOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")
_GITHUB_URL = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")
# A reusable workflow call: uses: OWNER/REPO/.github/workflows/NAME.yml@REF [# comment]
_USES = re.compile(r"(?P<head>^[ \t]*-?[ \t]*uses:[ \t]*['\"]?)(?P<src>[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+)"
                   r"/\.github/workflows/(?P<wf>[A-Za-z0-9._-]+\.ya?ml)@(?P<ref>[^\s'\"#]+)(?P<q>['\"]?)"
                   r"(?P<tail>[ \t]*#[^\n]*)?", re.M)
# The callers' default branch lines (as repo-baseline init writes them).
_BRANCH = re.compile(r"^(?P<lead>\s*branches:\s*)(?P<value>\[[^\]\n]*\])(?P<mark>\s*# your default branch\b.*)$", re.M)
PLACEHOLDER_OWNER = "OWNER"


class Refused(Exception):
    """The command will not change anything; the message says why and what to do."""

    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


@dataclass
class Plan:
    source: str
    version: str
    sha: str
    how_source: str
    writes: dict = field(default_factory=dict)      # Path -> new text
    lines: list = field(default_factory=list)       # what is done, one line each
    notes: list = field(default_factory=list)       # what to review or do next


def _git(path: Path, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def origin_source(tree: Path) -> str:
    """owner/repo of the github.com `origin` remote of the checkout tree is in; '' if none."""
    url = _git(tree, "remote", "get-url", "origin") or ""
    m = _GITHUB_URL.search(url)
    return m.group(1) if m else ""


def find_source(home: Path, explicit: str = "") -> tuple[str, str]:
    """(owner/repo of the harness, where it came from)."""
    if explicit:
        if not _SOURCE.match(explicit):
            raise Refused(f"--source must be OWNER/REPO of the harness, not {explicit!r}", 3)
        return explicit, "--source"
    try:
        src = (home / "SOURCE").read_text(encoding="utf-8").strip()
    except OSError:
        src = ""
    if src:
        if not _SOURCE.match(src):
            raise Refused(f"{home / 'SOURCE'} must hold OWNER/REPO, not {src!r}", 3)
        return src, "the release's harness/SOURCE"
    src = origin_source(home)
    if src:
        return src, "the origin remote of this clone"
    raise Refused("cannot tell which repo the harness comes from: this tree has no harness/SOURCE and no "
                  "github.com origin remote. Pass --source OWNER/REPO", 3)


def release_commit(home: Path, source: str, version: str, lk=None) -> str:
    """The commit of tag v<version>. In a clone: the local tag, and the clone must be at it."""
    tag = f"v{version}"
    if _git(home, "rev-parse", "--is-inside-work-tree") == "true":
        sha = _git(home, "rev-parse", "--verify", "-q", f"refs/tags/{tag}^{{commit}}")
        if not sha:
            raise Refused(f"unknown version {tag}: this clone has no tag {tag} (check the version, or run "
                          f"git fetch --tags in the harness clone)")
        head = _git(home, "rev-parse", "HEAD") or ""
        if head != sha:
            raise Refused(f"this harness clone is at {head[:12] or 'an unknown commit'}, not {tag} ({sha[:12]}): "
                          f"run git checkout {tag} in it first, so the callers come from that release")
        return sha
    if lk is None:
        from .releasecheck import live_gh_get
        lk = V.Lookups(gh_get=live_gh_get, http_json=None)
    sha, problem = V.tag_commit(lk, source, tag)
    if problem == "missing":
        raise Refused(f"unknown version {tag}: {source} has no tag {tag}")
    if problem or not sha or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused(f"could not read the commit of {tag} from {source}: {problem or 'no commit'}", 2)
    return sha


def pin(text: str, source: str, sha: str, version: str, workflows: set, movable: set) -> tuple[str, list]:
    """text with every harness `uses:` line pinned; and the other harness repos it names (left alone)."""
    foreign: list = []

    def sub(m: re.Match) -> str:
        src = m.group("src")
        if m.group("wf") not in workflows:
            return m.group(0)
        if src.lower() != source.lower() and src.split("/")[0] != PLACEHOLDER_OWNER and src.lower() not in movable:
            foreign.append(src)
            return m.group(0)
        return f"{m.group('head')}{source}/.github/workflows/{m.group('wf')}@{sha}{m.group('q')} # v{version}"
    return _USES.sub(sub, text), foreign


def _pins(text: str, workflows: set) -> list:
    return [m for m in _USES.finditer(text) if m.group("wf") in workflows]


def _shape(text: str) -> str:
    """The file without what the install sets or the team chooses: pins, branch values, blank ends."""
    text = _USES.sub(lambda m: f"{m.group('head')}HARNESS/.github/workflows/{m.group('wf')}@PIN", text)
    text = _BRANCH.sub(lambda m: f"{m.group('lead')}[BRANCH]{m.group('mark')}", text)
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


_SECRETS_HEAD = re.compile(r"^(?P<ind>[ \t]*)secrets:[ \t]*(?:#.*)?$")
_SECRET_LINE = re.compile(r"^(?P<ind>[ \t]+)(?P<name>[A-Za-z_][A-Za-z0-9_]*):[ \t]*\$\{\{[ \t]*secrets\.(?P=name)[ \t]*\}\}[ \t]*$")


def _by_name_block(lines: list) -> tuple | None:
    """(index of the `secrets:` line, its indent, [(index, name, indent)] of its by-name entries) of the one
    `secrets:` block that passes secrets by name; None when there is none or more than one."""
    found = []
    for i, line in enumerate(lines):
        m = _SECRETS_HEAD.match(line)
        if not m:
            continue
        ind, entries = len(m.group("ind").expandtabs()), []
        for j in range(i + 1, len(lines)):
            ln = lines[j]
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            if len(ln) - len(ln.lstrip()) <= ind:
                break
            e = _SECRET_LINE.match(ln)
            if e:
                entries.append((j, e.group("name"), e.group("ind")))
        found.append((i, ind, entries))
    return found[0] if len(found) == 1 else None


def add_by_name(text: str, template: str) -> tuple:
    """(new text, names added): the template's by-name `secrets:` lines the caller does not pass yet, added
    after its last one (FIX5-4: HARNESS_SI_VARS_TOKEN reaches the harness jobs only when the caller names it).
    Nothing is removed or reordered. A caller with no such block, or more than one, is left as it is."""
    want = _by_name_block(template.splitlines())
    lines = text.splitlines(keepends=True)
    have = _by_name_block([ln.rstrip("\n").rstrip("\r") for ln in lines])
    if not want or not have or not have[2]:
        return text, []
    names_have = {n for _j, n, _i in have[2]}
    missing = [n for _j, n, _i in want[2] if n not in names_have]
    if not missing:
        return text, []
    last, _n, ind = have[2][-1]
    nl = "\r\n" if lines[last].endswith("\r\n") else "\n"
    if not lines[last].endswith(("\n", "\r")):
        lines[last] += nl
    add = [f"{ind}{n}: ${{{{ secrets.{n} }}}}{nl}" for n in missing]
    return "".join(lines[:last + 1] + add + lines[last + 1:]), missing


PRT = "pull_request_target"


def _triggers(text: str) -> set | None:
    """The event names under `on:` (None when the file does not read as a workflow)."""
    import yaml
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict):
        return None
    on = data.get("on", data.get(True))          # YAML 1.1 reads a bare `on` as true
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return None


def _routes(triggers: set | None) -> set | None:
    """The triggers a caller stands for. pull_request_target counts only in a file that has no other
    trigger: beside others WF-01 refuses it, so such a file never stands in for self-improve-pr.yml."""
    if triggers is None:
        return None
    return set(triggers) if triggers == {PRT} else set(triggers) - {PRT}


def _stands_in(tpl_text: str, caller_text: str) -> bool:
    """A renamed caller of the same harness workflow stands in for a template only when they share a
    route (GS3-6, SI3-6): a renamed self-improve.yml never stands in for self-improve-pr.yml."""
    a, b = _routes(_triggers(tpl_text)), _routes(_triggers(caller_text))
    return True if a is None or b is None else bool(a & b)


def _branch_value(texts: list) -> str | None:
    for t in texts:
        m = _BRANCH.search(t)
        if m:
            return m.group("value")
    return None


def _rel(p: Path, root: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _add_parts(name: str, text: str, home: Path, src: str, sha: str, version: str, workflows: set) -> str:
    """The caller with each registered part it holds none of appended, pinned like the caller (add only:
    a caller that holds any job of a part keeps its own; WF-01 and the pin check judge it)."""
    from . import wfregistry
    doc = wfregistry.load(text) or {}
    have = set(doc.get("jobs") or {})
    for c in wfregistry.load_companions(home):
        if c.caller != name:
            continue
        part = (home / c.part).read_text(encoding="utf-8")
        if have & set(wfregistry.part_jobs(part)):
            continue
        body = part[part.index("\njobs:\n") + len("\njobs:\n"):]
        pinned, _ = pin(body, src, sha, version, workflows | {c.workflow}, set())
        text = text.rstrip("\n") + "\n\n" + pinned.rstrip("\n") + "\n"
    return text


_JOBS = re.compile(r"^jobs:[ \t]*(?:#.*)?$")
VERDICT_JOB = "verdict"


def _job_blocks(lines: list) -> tuple:
    """(job indent, {job id: (first line, end line)}) of the top-level `jobs:` block of a workflow's lines
    (line ends stripped); (0, {}) when there is no plain `jobs:` block. A job runs up to the next job or
    top-level key; blank lines and comments at or left of the job indent at its end (the next job's
    heading comments) are left out. A job id seen twice, or a heading that is not a plain `id:`, maps to None."""
    start = next((i for i, ln in enumerate(lines) if _JOBS.match(ln)), None)
    if start is None:
        return 0, {}
    ind, heads, stop = 0, [], len(lines)

    def lead(ln: str) -> int:
        return len(ln) - len(ln.lstrip(" "))
    for i in range(start + 1, len(lines)):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if lead(ln) == 0:
            stop = i
            break
        ind = ind or lead(ln)
        if lead(ln) < ind:
            return 0, {}
        if lead(ln) == ind:
            m = re.match(r"^ *([A-Za-z0-9_-]+):[ \t]*(?:#.*)?$", ln)
            heads.append((i, m.group(1) if m else ""))
    blocks: dict = {}
    for n, (first, name) in enumerate(heads):
        end = heads[n + 1][0] if n + 1 < len(heads) else stop
        while end - 1 > first and (not lines[end - 1].strip()
                                   or (lines[end - 1].lstrip().startswith("#") and lead(lines[end - 1]) <= ind)):
            end -= 1
        blocks[name] = None if name in blocks or not name else (first, end)
    return ind, blocks


def set_verdict(rel: str, text: str, template: str) -> tuple:
    """(new text, changed) with the caller's `verdict` job replaced by the template's, as text (the
    template's comments come with it; the rest of the file is kept byte for byte). Unchanged when the job
    already reads as the template's. Refused when the job cannot be found as one plain block, or the
    result does not read as the template's job: then nothing is guessed."""
    import yaml
    try:
        want = ((yaml.safe_load(template) or {}).get("jobs") or {}).get(VERDICT_JOB)
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return text, False
    if not isinstance(want, dict) or not isinstance(doc, dict):
        return text, False
    jobs = doc.get("jobs") or {}
    if jobs.get(VERDICT_JOB) == want:
        return text, False
    hint = (f"copy the `{VERDICT_JOB}` job of harness/templates/caller/pr-gate.yml over yours by hand (WF-01 and the "
            "pin check accept only that job), commit, and run again. Nothing was written")
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").split("\n")
    ind, blocks = _job_blocks(lines)
    t_lines = template.replace("\r\n", "\n").split("\n")
    t_ind, t_blocks = _job_blocks(t_lines)
    have, tb = blocks.get(VERDICT_JOB), t_blocks.get(VERDICT_JOB)
    if not have or not tb or ind < t_ind:
        raise Refused(f"{rel}: the `{VERDICT_JOB}` job was not found as one plain job block; {hint}")
    pad = " " * (ind - t_ind)
    body = [(pad + ln) if ln.strip() else ln for ln in t_lines[tb[0]:tb[1]]]
    new_lines = lines[:have[0]] + body + lines[have[1]:]
    new = nl.join(new_lines)
    try:
        got = yaml.safe_load(new) or {}
    except yaml.YAMLError:
        got = {}
    gj = got.get("jobs") if isinstance(got, dict) else None
    if not isinstance(gj, dict) or gj.get(VERDICT_JOB) != want or \
            {k: v for k, v in gj.items() if k != VERDICT_JOB} != {k: v for k, v in jobs.items() if k != VERDICT_JOB} or \
            {k: v for k, v in got.items() if k != "jobs"} != {k: v for k, v in doc.items() if k != "jobs"}:
        raise Refused(f"{rel}: the `{VERDICT_JOB}` job could not be written as the template's; {hint}")
    return new, True


def _gate_job_refusal(rel: str, text: str, src: str, movable: set = frozenset()) -> str:
    """'' or why a caller that calls the gate cannot be re-pinned as is: the job that calls pr-gate.yml
    must be named `harness`, the job the release's verdict jobs read (review of #330, N2; the pin
    check and INT-WORKFLOW refuse any other id). Not renamed here: other jobs may read it by its id."""
    from . import wfregistry
    doc = wfregistry.load(text)
    if doc is None:
        return ""
    jobs = doc.get("jobs") or {}
    ours = {src.lower()} | set(movable)
    ids = [j for j in wfregistry.gate_call_ids(doc)
           if str(jobs[j].get("uses") or "").strip().lower().split("/.github/workflows/")[0] in ours]
    if not ids or wfregistry.GATE_JOB in ids:
        return ""
    taken = f" (and rename or remove the job now called `{wfregistry.GATE_JOB}`)" if wfregistry.GATE_JOB in jobs else ""
    return (f"{rel}: the job that calls {src}'s pr-gate.yml is `{ids[0]}`; this release's verdict jobs read the job "
            f"`{wfregistry.GATE_JOB}`, and the pin check refuses any other id. Rename `{ids[0]}` to "
            f"`{wfregistry.GATE_JOB}`{taken} and every needs.{ids[0]} that reads it, commit, and run again. Nothing was written")


def plan(repo: Path, home: Path, *, version: str = "", source: str = "", self_improve: bool = False,
         replace_source: tuple = (), lk=None) -> Plan:
    repo, home = Path(repo).resolve(), Path(home).resolve()
    if _git(repo, "rev-parse", "--is-inside-work-tree") != "true":
        raise Refused(f"{repo} is not a git checkout: run this in the product repo's clone")
    status = _git(repo, "status", "--porcelain")
    if status is None:
        raise Refused(f"could not read git status of {repo}")
    if status:
        raise Refused(f"{repo} has uncommitted changes: commit or stash them first, so this change can be "
                      f"reviewed on its own")
    version = (version or "").strip().removeprefix("v") or (home / "VERSION").read_text(encoding="utf-8").strip()
    if V.parse_harness_version(version) is None:
        raise Refused(f"unknown version {version!r}: give a harness release version such as 4.0.0 or 4.0.0-beta.1", 3)
    src, how = find_source(home, source)
    movable = set()
    for old in replace_source or ():
        if not _SOURCE.match(old):
            raise Refused(f"--replace-source must be OWNER/REPO, not {old!r}", 3)
        movable.add(old.lower())
    sha = release_commit(home, src, version, lk)
    out = Plan(source=src, version=version, sha=sha, how_source=how)

    templates = sorted((home / "templates" / "caller").glob("*.yml"))
    if not templates:
        raise Refused(f"no caller templates in {home / 'templates' / 'caller'}", 3)
    # An installed add-on's caller parts (templates/caller/parts/, registered in companion-calls.d)
    # join the template they belong to: a new caller gets them, an existing one gets them added.
    from . import wfregistry
    try:
        composed = {t.name: wfregistry.compose(t.name, t.read_text(encoding="utf-8"), home) for t in templates}
    except (OSError, wfregistry.RegistryError) as exc:
        raise Refused(f"an add-on caller part cannot be used: {exc}", 3) from None

    def _tpl(t: Path) -> str:
        return composed[t.name]
    workflows = {m.group("wf") for t in templates for m in _USES.finditer(_tpl(t))}
    wf_dir = repo / ".github" / "workflows"
    existing = {t.name: (wf_dir / t.name).read_text(encoding="utf-8") for t in templates if (wf_dir / t.name).is_file()}
    # Callers the team renamed: other workflow files that call a harness workflow (SETUPREL2-4).
    names = {t.name for t in templates}
    renamed = {}
    for f in (sorted(wf_dir.iterdir()) if wf_dir.is_dir() else []):
        if f.is_file() and f.suffix in (".yml", ".yaml") and f.name not in names:
            text = f.read_text(encoding="utf-8")
            if _pins(text, workflows):
                renamed[f.name] = text
    ours = {src.lower()} | movable
    called: dict = {}
    for name, text in renamed.items():
        for m in _pins(text, workflows):
            if m.group("src").lower() in ours:
                called.setdefault(m.group("wf"), set()).add(name)
    # The harness workflows the optional (self-improvement) callers call: a renamed caller of one of them
    # means the repo has self-improvement, so it gets the pair.
    optional_wfs = {m.group("wf") for t in templates if t.name in OPTIONAL for m in _pins(_tpl(t), workflows)}
    # Harness workflows that more than one template calls (the self-improvement pair). Only there do the
    # triggers decide which template a renamed caller stands in for; for every other template any caller
    # of its workflow stands in, whatever its triggers (FIX4-8: a full scan kept on a schedule).
    per_wf: dict = {}
    for t in templates:
        for wf in {m.group("wf") for m in _pins(_tpl(t), workflows)}:
            per_wf[wf] = per_wf.get(wf, 0) + 1
    shared_wfs = {wf for wf, n in per_wf.items() if n > 1}
    has_si = any(o in existing for o in OPTIONAL) or bool(optional_wfs & set(called))
    branch = _branch_value(list(existing.values()) + list(renamed.values()))
    seen = {"own": 0, "other": 0, "foreign": set()}

    def _with_secrets(target: Path, text: str, tpl: str) -> str:
        """A self-improvement caller gets the template's by-name secrets it lacks (FIX5-4)."""
        new, added = add_by_name(text, tpl)
        if added:
            out.writes[target] = new
            out.lines.append(f"secret {_rel(target, repo)}: added {', '.join(added)} to secrets: (passed by name)")
        elif not (_by_name_block(text.splitlines()) or (0, 0, []))[2]:
            # No by-name block to add to (none, `secrets: inherit`, or more than one): say what to write.
            want = [n for _j, n, _i in (_by_name_block(tpl.splitlines()) or (0, 0, []))[2]]
            if want:
                name = target.name if target.name in OPTIONAL else OPTIONAL[0]
                out.notes.append(f"{_rel(target, repo)}: pass the self-improvement secrets by name under secrets: as "
                                 f"harness/templates/caller/{name} does ({', '.join(want)}); not changed here")
        return new

    def repin(target: Path, old: str) -> str:
        """Re-pin one existing caller; the new text."""
        rel = _rel(target, repo)
        new, foreign = pin(old, src, sha, version, workflows, movable)
        for f in sorted(set(foreign)):
            out.notes.append(f"{rel} calls {f}, not {src}: not changed. If the harness moved there from that repo, "
                             f"run again with --replace-source {f}")
        seen["foreign"] |= set(foreign)
        own = [m for m in _pins(new, workflows) if m.group("src").lower() == src.lower()]
        seen["own" if own else "other"] += 1
        if new != old:
            was = sorted({(m.group("tail") or "").strip().lstrip("#").strip() or m.group("ref")[:12]
                          for m in _pins(old, workflows)})
            out.writes[target] = new
            out.lines.append(f"repin  {rel} ({', '.join(was)} -> v{version})")
        elif own:
            out.lines.append(f"ok     {rel} (already v{version})")
        else:
            out.lines.append(f"other  {rel}: calls {', '.join(sorted(set(foreign)))} (not changed)")
        return new

    gate_tpl = next((_tpl(t) for t in templates if t.name == "pr-gate.yml"), "")

    def _gate_verdict(target: Path, text: str) -> str:
        """A caller of this harness's gate gets the release template's verdict job (review r13 C1)."""
        if not gate_tpl or not any(m.group("wf") == "pr-gate.yml" and m.group("src").lower() == src.lower()
                                   for m in _pins(text, workflows)):
            return text
        new, changed = set_verdict(_rel(target, repo), text, gate_tpl)
        if changed:
            out.writes[target] = new
            out.lines.append(f"verdict {_rel(target, repo)}: the verdict job written as the v{version} template has it")
        return new

    for t in templates:
        target = wf_dir / t.name
        rel = _rel(target, repo)
        tpl = _tpl(t)
        rendered, _ = pin(tpl, src, sha, version, workflows, set())
        if t.name not in existing:
            stands_in = sorted({n for m in _pins(tpl, workflows) for n in called.get(m.group("wf"), ())
                                if m.group("wf") not in shared_wfs or _stands_in(tpl, renamed[n])})
            if stands_in:
                out.lines.append(f"keep   {rel}: not added, {', '.join(stands_in)} already calls this harness workflow "
                                 "(re-pinned below)")
                continue
            # The self-improvement callers come as a pair: a repo that has one gets the other (the
            # pull_request_target routes moved from self-improve.yml into self-improve-pr.yml).
            if t.name in OPTIONAL and not self_improve and not has_si:
                out.lines.append(f"skip   {rel}: optional (add --self-improve to install it)")
                continue
            if branch:
                rendered = _BRANCH.sub(lambda m: f"{m.group('lead')}{branch}{m.group('mark')}", rendered)
            out.writes[target] = rendered
            out.lines.append(f"add    {rel}")
            continue
        old = existing[t.name]
        if not _pins(old, workflows):
            out.lines.append(f"keep   {rel}: it calls no harness workflow (not changed)")
            continue
        why = _gate_job_refusal(rel, old, src, movable)
        if why:
            raise Refused(why)
        new = repin(target, old)
        new = _gate_verdict(target, new)
        added = _add_parts(t.name, new, home, src, sha, version, workflows)
        if added != new:
            out.writes[target] = new = added
            out.lines.append(f"parts  {rel} (the add-on jobs added, pinned v{version})")
        if t.name in OPTIONAL:
            new = _with_secrets(target, new, tpl)
        if _shape(new) != _shape(rendered):
            out.notes.append(f"{rel} differs from the v{version} template besides the pin: compare it with "
                             f"harness/templates/caller/{t.name} (new permissions, inputs or triggers)")
    for name, old in renamed.items():
        why = _gate_job_refusal(_rel(wf_dir / name, repo), old, src, movable)
        if why:
            raise Refused(why)
        new = repin(wf_dir / name, old)
        new = _gate_verdict(wf_dir / name, new)
        if any(m.group("wf") in optional_wfs for m in _pins(new, workflows)):
            for t in templates:
                if t.name in OPTIONAL:
                    new = _with_secrets(wf_dir / name, new, t.read_text(encoding="utf-8"))
    # The beta.1 self-improvement caller held pull_request_target beside its other triggers; it now lives
    # in self-improve-pr.yml and WF-01 refuses it beside others (wf-si-prt-split). Say exactly what to do.
    si_files = {n: existing[n] for n in OPTIONAL if n in existing}
    si_files.update({n: renamed[n] for wf in optional_wfs for n in called.get(wf, ())})
    for name, text in sorted(si_files.items()):
        trig = _triggers(text) or set()
        if PRT in trig and trig != {PRT}:
            out.notes.append(f".github/workflows/{name}: remove the {PRT} trigger (its lines under on:). It now lives in "
                             f"self-improve-pr.yml; WF-01 refuses it beside other triggers (wf-si-prt-split)")
    if seen["other"] and not seen["own"]:
        foreign = sorted(seen["foreign"])
        raise Refused(f"no caller calls {src}; they call {', '.join(foreign) or 'another harness repo'}. Nothing was "
                      f"written. If the harness moved, run again with --replace-source "
                      f"{foreign[0] if foreign else 'OLD_OWNER/OLD_REPO'}")

    if V.is_beta(version):
        updates = repo / ".harness" / "updates.yml"
        if updates.is_file():
            from . import channel as CH
            text = updates.read_text(encoding="utf-8")
            new = CH.write_channel(text, "beta")
            if new != text:
                out.writes[updates] = new
                out.lines.append(f"set    {_rel(updates, repo)}: harness_channel: beta (v{version} is a beta)")
        else:
            out.notes.append(f"v{version} is a beta: when you copy the settings, set harness_channel: beta in "
                             f".harness/updates.yml, or the gate refuses the beta pin")
    out.notes.extend(_baseline_next(repo, home, src))
    if self_improve or has_si:
        out.notes.extend(_agents_next(repo, home))
    return out


def _agents_next(repo: Path, home: Path) -> list:
    """Self-improvement needs the generated agent instructions block in AGENTS.md (HX-SELFIMPROVE fails
    without it while on). Not written here: it is rendered from .harness/app.yml, which may not exist yet."""
    from .agentsmd import BEGIN
    p = repo / "AGENTS.md"
    if p.is_file() and BEGIN in p.read_text(encoding="utf-8", errors="replace"):
        return []
    return [f"Next, write the agent instructions block into AGENTS.md (self-improvement needs it): "
            f"cd {home / 'lib'} && HARNESS_REPO_ROOT={repo} python3.12 -m harnesslib agents-md --write, "
            f"then commit it with the callers"]


def _baseline_next(repo: Path, home: Path, source: str) -> list:
    rb = home / "github" / "repo-baseline" / "repo-baseline"
    app = origin_source(repo) or "OWNER/APP"
    pattern = f"{source}/.github/workflows/*@*"
    bt = repo / ".harness" / "baseline.toml"
    if not bt.is_file():
        return [f"Next, allow the harness workflows in the repo's actions settings (and write the owners and "
                f"baseline files): cd {repo} && python3.12 {rb} init --repo {app} --harness-source {source}"]
    if pattern in bt.read_text(encoding="utf-8"):
        return [f".harness/baseline.toml already allows {pattern}"]
    return [f"Next, add \"{pattern}\" to patterns_allowed under [actions] in .harness/baseline.toml, then apply it: "
            f"python3.12 {rb} --config .harness/baseline.toml plan --repo {app} (and --apply after review)"]


def apply(p: Plan) -> None:
    for path, text in p.writes.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def run(argv=None, home: Path | None = None, lk=None, out=print) -> int:
    ap = argparse.ArgumentParser(
        prog="install-callers",
        description="Install or upgrade the harness callers in a product repo: writes .github/workflows/*.yml "
                    "from harness/templates/caller/, pinned to the release commit with its # vX.Y.Z comment. "
                    "Run it from the harness release you install (a clone at the release tag, or the image). "
                    "Dry run unless --apply.",
        epilog="Example, from a clone at the release tag next to the product repo: "
               "git clone --branch v4.0.0 https://github.com/OWNER/HARNESS && "
               "python3.12 HARNESS/harness/bin/install-callers --repo-dir APP --apply. "
               "Exit codes: 0 done, 1 refused, 2 GitHub lookup failed, 3 configuration problem.")
    ap.add_argument("--repo-dir", default=".", help="the product repo checkout (default: current folder); must be clean")
    ap.add_argument("--version", default="", help="harness release to pin, X.Y.Z or X.Y.Z-beta.N (default: harness/VERSION "
                    "of this tree); its tag must exist")
    ap.add_argument("--source", default="", help="OWNER/REPO of the harness (default: harness/SOURCE of the release, "
                    "else the origin remote of this clone)")
    ap.add_argument("--self-improve", action="store_true", help="also install the self-improve caller (optional, off "
                    "by default); an existing one is always re-pinned")
    ap.add_argument("--replace-source", action="append", default=[], metavar="OWNER/REPO",
                    help="also re-pin callers that call this older harness repo (after a rename or a move)")
    ap.add_argument("--apply", action="store_true", help="write the files (default: dry run, print only)")
    a = ap.parse_args(argv)
    if home is None:
        from . import paths
        home = paths.home()
    try:
        p = plan(Path(a.repo_dir), home, version=a.version, source=a.source, self_improve=a.self_improve,
                 replace_source=tuple(a.replace_source), lk=lk)
    except Refused as exc:
        out(f"refused: {exc}")
        return exc.code
    except (OSError, UnicodeDecodeError) as exc:
        out(f"could not read a file: {exc}")
        return 3
    out(f"harness {p.source} v{p.version} at {p.sha} (source: {p.how_source})")
    for line in p.lines:
        out(f"  {line}")
    if not p.writes:
        out("Nothing to change.")
    elif a.apply:
        apply(p)
        out(f"Wrote {len(p.writes)} file(s). Nothing is committed: open a pull request with the change.")
    else:
        out(f"Dry run: nothing written. Run again with --apply to write {len(p.writes)} file(s).")
    for n in p.notes:
        out(f"- {n}")
    return 0


def main(argv=None) -> int:
    return run(argv)


if __name__ == "__main__":
    sys.exit(main())
