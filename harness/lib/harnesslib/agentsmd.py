"""The generated agent instructions block (plan 3.10): rendered from
harness/templates/agents/self-improve-agent.md and the repo's settings, kept between two marker lines.

    python -m harnesslib agents-md            print the block
    python -m harnesslib agents-md --write    put the current block into the instruction files
    python -m harnesslib agents-md --check    exit 1 (agent_instructions_stale) when a file's block differs

Files (C7: Copilot reads AGENTS.md; Claude Code reads CLAUDE.md):
  AGENTS.md                         always; created when missing
  CLAUDE.md                         when it exists and does not import AGENTS.md (a line `@AGENTS.md`)
  .github/copilot-instructions.md   when it exists
Text outside the markers is never changed. A file whose markers are broken (one without the other,
twice, or in the wrong order) is refused: a person fixes it.

What the block is made of, so that it changes when the settings change:
  how the repo builds and tests   .harness/app.yml (root, solution, test projects, critical paths)
  what the gate checks            harness/config/checks.yml, pr-gate section (planned checks left out)
  paths an agent may not change   harnesslib.agentpaths.LOCKED_PATTERNS when present, else the
                                  template's general list
  pull request rules              harness/templates/agents/draft-pull-requests.md

render() is the text between the markers, without them, and is deterministic (no dates, no
version, no absolute paths): selfimprove/health.py compares it with AGENTS.md (HX-SELFIMPROVE,
reason agent_instructions_stale). --check writes no result file: agents-md has no check id of its own.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

BEGIN = "<!-- harness:agent-instructions begin -->"
END = "<!-- harness:agent-instructions end -->"

TEMPLATE = Path("templates") / "agents" / "self-improve-agent.md"
DRAFTS = Path("templates") / "agents" / "draft-pull-requests.md"
STALE = "agent_instructions_stale"
AGENTS_FILE = "AGENTS.md"
OPTIONAL_FILES = ("CLAUDE.md", ".github/copilot-instructions.md")   # kept current only when they exist
_IMPORTS_AGENTS = re.compile(r"(?m)^\s*@AGENTS\.md\s*$")
_TEMPLATE_NOTE = re.compile(r"\A\s*<!--.*?-->\s*\n", re.S)
TIER_NOTE = {"code_security": " (with GitHub Code Security)", "secret_protection": " (with GitHub Secret Protection)"}

# Used when harnesslib.agentpaths has no pattern list (its owner group not merged yet).
LOCKED_GENERAL = (
    "Workflows and local actions: `.github/workflows/`, `.github/actions/`, `action.yml`",
    "Who reviews, and what agents are told: `CODEOWNERS`, `.github/hooks/`, `.github/agents/`, "
    "`.github/instructions/`, `.github/copilot-instructions.md`, `AGENTS.md`, `CLAUDE.md`, `.claude/`",
    "How git reads the tree: `.gitattributes`, `.gitmodules`",
    "Harness settings that relax or route a check: rollout, suppressions, baselines, accepted access, advisory "
    "decisions, alert routes, flaky test quarantine, guard allowlists, ignore files of the scanners, and the "
    "self-improvement settings and dismissals",
)


class AgentsMdError(ValueError):
    """A file the command cannot update safely (broken markers)."""


# ---------------------------------------------------------------- render


def is_harness_repo(repo_root) -> bool:
    root = Path(repo_root)
    return (root / "harness" / "VERSION").is_file() and (root / "harness" / "lib" / "harnesslib").is_dir()


def _bullets(lines) -> str:
    return "\n".join(f"- {x}" for x in lines)


def _build(repo_root: Path, harness_repo: bool) -> tuple[str, str]:
    """(the build and test lines, the critical paths paragraph or "")."""
    from . import app as appmod
    from .policy import PolicyError
    try:
        a = appmod.load(repo_root)
    except (PolicyError, OSError):
        a = None
    if a is None:
        lines = ["The solution and test projects are set in `.harness/app.yml` (it cannot be read as it is now: "
                 "fix it first).",
                 "Build: `dotnet build <solution>`. Tests: `dotnet test <solution>`."]
        critical = ""
    else:
        lines = [f"App root: `{a.root}`. Solution: `{a.solution}`.",
                 f"Build: `dotnet build {a.solution}`.",
                 f"Tests: `dotnet test {a.solution}`. Test projects match "
                 + ", ".join(f"`{g}`" for g in a.test_globs) + " (under the app root); security test projects match "
                 + ", ".join(f"`{p}`" for p in a.security_test_projects) + "."]
        if a.infra_dir:
            lines.append(f"Infrastructure code: `{a.infra_dir}`.")
        critical = ""
        if a.critical_paths:
            rows = []
            for c in a.critical_paths:
                files = ", ".join(f"`{f}`" for f in c.files)
                rows.append(f"`{c.name}`: {files}")
            critical = ("\nCode on a critical path needs a test that carries "
                        "`[Trait(\"Harness\", \"critical:<name>\")]` with the path's name:\n\n" + _bullets(rows) + "\n")
    if harness_repo:
        lines.append("The harness's own tests: `(cd harness && python -m pytest -q)`.")
    return _bullets(lines), critical


def _checks(harness_home: Path, harness_repo: bool) -> str:
    from .policy import load_registry
    reg = load_registry(Path(harness_home) / "config" / "checks.yml")
    rows = []
    for c in reg.workflows.get("pr-gate", []):
        if c.planned or (c.requires == "central" and not harness_repo):
            continue
        note = " (the harness repo only)" if c.requires == "central" else TIER_NOTE.get(c.requires, "")
        rows.append(f"`{c.id}` {c.title}{note}")
    return _bullets(rows)


def _locked(harness_repo: bool) -> str:
    try:
        from . import agentpaths
        patterns = getattr(agentpaths, "LOCKED_PATTERNS", None)
    except ImportError:
        patterns = None
    if not patterns:
        return _bullets(LOCKED_GENERAL)
    keep = [f"`{p}`" for p in patterns if harness_repo or not str(p).startswith("harness/")]
    if harness_repo:
        # FIX11-7: the harness repo's own name rule (HX-BOTPR and the agent guard hook lock it too).
        names = " or ".join(f"`{str(n).rstrip('*').capitalize()}`" for n in getattr(agentpaths, "HARNESS_REPO_LOCKED_NAMES", ()))
        if names:
            keep.append(f"every file whose name starts with {names} (any case), in any folder (this repo only)")
    return _bullets(keep)


def _drafts(harness_home: Path) -> str:
    """The draft pull request rules, without their paste note and heading."""
    text = (Path(harness_home) / DRAFTS).read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if not ln.startswith("<!--") and not ln.startswith("#")]
    body = "\n".join(lines).strip()
    return "- Otherwise:\n" + "\n".join("  " + ln if ln else ln for ln in body.splitlines())


def render(harness_home, repo_root) -> str:
    """The block between the markers (without them), for this repo and this harness."""
    home, root = Path(harness_home), Path(repo_root)
    harness_repo = is_harness_repo(root)
    text = _TEMPLATE_NOTE.sub("", (home / TEMPLATE).read_text(encoding="utf-8"), count=1)
    build, critical = _build(root, harness_repo)
    parts = {"{{BUILD}}": build, "{{CRITICAL}}": critical, "{{CHECKS}}": _checks(home, harness_repo),
             "{{LOCKED}}": _locked(harness_repo), "{{DRAFTS}}": _drafts(home)}
    for key, value in parts.items():
        text = text.replace(key, value)
    left = re.findall(r"\{\{[A-Z]+\}\}", text)
    if left:
        raise AgentsMdError(f"{TEMPLATE}: unknown placeholder {left[0]}")
    return text.strip() + "\n"


# ---------------------------------------------------------------- the files


def block_of(text: str) -> str | None:
    """The text between the markers, None when the file has none. Broken markers raise AgentsMdError."""
    b, e = text.count(BEGIN), text.count(END)
    if b == 0 and e == 0:
        return None
    if b != 1 or e != 1 or text.index(BEGIN) > text.index(END):
        raise AgentsMdError("the harness markers are broken (each must appear once, begin before end)")
    return text.split(BEGIN, 1)[1].split(END, 1)[0]


def apply(text: str, block: str) -> str:
    """The file text with the block put between the markers (appended with the markers when absent)."""
    wrapped = f"{BEGIN}\n{block.strip()}\n{END}"
    if block_of(text) is None:
        head = text.rstrip("\n")
        return (head + "\n\n" if head else "") + wrapped + "\n"
    before, rest = text.split(BEGIN, 1)
    after = rest.split(END, 1)[1]
    return before + wrapped + after


def _read(p: Path) -> str:
    with open(p, encoding="utf-8", newline="") as fh:     # keep the file's own line endings
        return fh.read()


def targets(repo_root) -> list[str]:
    """The instruction files this repo keeps the block in (repo-relative)."""
    root = Path(repo_root)
    out = [AGENTS_FILE]
    for name in OPTIONAL_FILES:
        p = root / name
        if not p.is_file():
            continue
        if name == "CLAUDE.md" and _IMPORTS_AGENTS.search(_read(p)):
            continue
        out.append(name)
    return out


def fix_command(repo_root) -> str:
    """The write command for this repo, with HARNESS_REPO_ROOT (review r13 M4: run from a harness clone's
    harness/lib, the command otherwise writes the harness clone's own files)."""
    import shlex
    return f"HARNESS_REPO_ROOT={shlex.quote(str(Path(repo_root).resolve()))} python -m harnesslib agents-md --write"


def stale(harness_home, repo_root) -> list[str]:
    """One plain line per instruction file whose block is missing or differs; [] when all are current."""
    root = Path(repo_root)
    want = render(harness_home, root).strip()
    out = []
    for name in targets(root):
        p = root / name
        if not p.is_file():
            out.append(f"{name}: missing (run {fix_command(root)})")
            continue
        try:
            have = block_of(_read(p))
        except AgentsMdError as exc:
            out.append(f"{name}: {exc}")
            continue
        if have is None:
            out.append(f"{name}: has no generated agent instructions block")
        elif have.strip() != want:
            out.append(f"{name}: the agent instructions block is stale")
    return out


def write(harness_home, repo_root) -> list[str]:
    """Put the current block into every target file; returns the files changed. Refuses (AgentsMdError)
    before writing anything when a file's markers are broken."""
    root = Path(repo_root)
    block = render(harness_home, root)
    plan = []
    for name in targets(root):
        p = root / name
        old = _read(p) if p.is_file() else ""
        try:
            new = apply(old, block)
        except AgentsMdError as exc:
            raise AgentsMdError(f"{name}: {exc}") from None
        if new != old:
            plan.append((p, name, new))
    for p, _name, new in plan:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(new)
    return [name for _p, name, _new in plan]


def main(a) -> int:
    """`python -m harnesslib agents-md --write | --check`"""
    from . import paths
    do_write, do_check = bool(getattr(a, "write", False)), bool(getattr(a, "check", False))
    if do_write and do_check:
        print("agents-md: give --write or --check, not both", file=sys.stderr)
        return 2
    home, root = paths.home(), paths.repo()
    try:
        if do_write:
            changed = write(home, root)
            print("agents-md: " + (f"wrote the block to {', '.join(changed)}" if changed else "every block is current"))
            return 0
        if do_check:
            problems = stale(home, root)
            if problems:
                for line in problems:
                    print(f"{STALE}: {line}")
                print(f"Fix: from harnesslib's folder (harness/lib of a harness clone at the pinned release), run "
                      f"{fix_command(root)} and merge the change (a person's pull request: the files are agent-locked).")
                return 1
            print("agents-md: every block is current")
            return 0
        sys.stdout.write(render(home, root))
        return 0
    except AgentsMdError as exc:
        print(f"agents-md: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - could not run (2), never the "stale" answer (1)
        print(f"agents-md: could not run: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
