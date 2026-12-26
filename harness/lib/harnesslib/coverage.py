"""HX-COVERAGE: coverage drift (plan 3.4). Two inventories from the code and their comparison:

1. what the repo holds: languages (by extension and `#!` line), package ecosystems (by manifest),
   infrastructure and pipeline files (by signature), with vendored and generated paths left out;
2. what is covered: read from the repo's own workflows (and the harness workflows they call), its
   Dependabot file, app.yml and, when given, the code scanning default setup.

Anything in the first with nothing in the second is a Gap. The module knows no specific repo or
gap: config/tool-capabilities.yml translates a tool setting into file types, the same way for every
language, ecosystem or framework the tool supports. Only general facts live in that table.
"""
from __future__ import annotations

import fnmatch
import functools
import json
import os
import re
import shlex
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath

import yaml

from .policy import PolicyError, load_yaml

CHECK_ID = "HX-COVERAGE"
AREAS = ("language", "ecosystem", "infrastructure", "pipeline", "files", "build-scope", "critical-path",
         "entry-point", "harness")
CAPABILITIES_FILE = "tool-capabilities.yml"
# The harness repo's own paths that are never a build-scope or ecosystem gap (templates a product repo
# copies, the fixture app, test fixtures). Harness tree only, agent-locked (agentpaths.LOCKED_PATTERNS).
EXCLUSIONS_FILE = "coverage-exclusions.yml"
# The areas a coverage-exclusions.yml entry may name (`areas:`). An entry without `areas:` applies to
# DEFAULT_EXCLUDED_AREAS (the 4.0.0-beta.5 meaning). Language, files, pipeline and critical-path are never
# excluded: a path the harness repo keeps must still be read by a code, pipeline or secrets scan.
EXCLUDED_AREAS = ("build-scope", "ecosystem", "infrastructure", "entry-point")
DEFAULT_EXCLUDED_AREAS = ("build-scope", "ecosystem")
MAX_PATHS = 20
MAX_FILES = 200_000             # a checkout larger than this is cut off (the detail says so)
HEAD_BYTES = 4096               # signatures and `#!` lines are read from the start of a file
TOOL_KINDS = ("code-scanning", "infrastructure", "dependency-gate", "secrets", "pipeline")
COVER_KEYS = ("languages", "ecosystems", "infrastructure", "pipelines")
SECTION_KEYS = {
    "languages": ("kind", "extensions", "filenames", "interpreters"),
    "ecosystems": ("manifests", "recursive", "advisories", "paths"),
    "infrastructure": ("extensions", "filenames", "contains"),
    "pipelines": ("paths", "contains"),
}
TOOL_KEYS = ("kind", "match", "setting", "scope_flags", "default", "rule_files", "language_ids", "values")
# What each area misses ("needs").
NEEDS = {"language": "code-scanning", "files": "code-scanning", "infrastructure": "iac-scan",
         "pipeline": "pipeline-scan", "build-scope": "build", "critical-path": "test", "entry-point": "test"}
# A workflow reference to a secret that is not the job's own token.
_SECRET_REF = re.compile(r"\$\{\{[^}]*\bsecrets\.(?!GITHUB_TOKEN\b)[A-Za-z_][A-Za-z0-9_]*", re.I)
_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_SHELL_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_ITEM_BAD = re.compile(r"[^a-z0-9._@+-]+")
# Names of the harness tree inside a workflow (a docker mount of it, or a path below it).
HOME_VARS = ("HARNESS_HOME",)
REPO_VARS = ("PWD", "GITHUB_WORKSPACE")
_CRITICAL_TRAIT = r"""["']Harness["']\s*,\s*["']critical:{name}["']"""
_ENTRY_CLASS = re.compile(r"^\s*(?:public\s+|internal\s+)?(?:sealed\s+|partial\s+)*class\s+([A-Z]\w*(?:Controller|AppService))\b",
                          re.M)
_TEST_SDK = re.compile(r"Microsoft\.NET\.Test\.Sdk|<IsTestProject>\s*true\s*</IsTestProject>", re.I)
_PROJECT_EXT = (".csproj", ".vbproj", ".fsproj")
_SOLUTION_EXT = (".sln", ".slnx")


@dataclass
class Gap:
    area: str                 # one of AREAS
    item: str                 # what is uncovered, lower case (a language, an ecosystem, a file type, a path name)
    needs: str                # what kind of coverage is missing (e.g. "code-scanning", "dependabot", "gate", "test")
    paths: list = field(default_factory=list)   # up to 20 example paths
    count: int = 0            # files or places found
    tools: list = field(default_factory=list)   # known tools (tool-capabilities.yml) that could cover it
    in_repo: bool = False     # a setting in the repo itself fixes it (a tool it already runs, a scope, a file)
    where: list = field(default_factory=list)   # files where a tool that could cover it is configured
    detail: str = ""          # plain words: why it counts as uncovered

    @property
    def identity(self) -> str:
        """The signal identity: coverage:<area>:<item>:<needs> (model.Signal.identity)."""
        return f"coverage:{self.area}:{self.item}:{self.needs}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["identity"] = self.identity
        return d


# --------------------------------------------------------------------------------- capabilities


@dataclass
class Capabilities:
    languages: dict
    ecosystems: dict
    infrastructure: dict
    pipelines: dict
    tools: dict
    skip_paths: list
    cloud_logins: list
    build_output: list = field(default_factory=list)
    container_runners: list = field(default_factory=list)


def load_capabilities(harness_home: Path) -> Capabilities:
    """config/tool-capabilities.yml, checked: every entry of a section has the same keys."""
    path = Path(harness_home) / "config" / CAPABILITIES_FILE
    data = load_yaml(path)
    for section, keys in SECTION_KEYS.items():
        entries = data.get(section)
        if not isinstance(entries, dict) or not entries:
            raise PolicyError(f"{path}: {section} must be a non-empty mapping")
        for name, entry in entries.items():
            if not isinstance(entry, dict) or tuple(sorted(entry)) != tuple(sorted(keys)):
                raise PolicyError(f"{path}: {section}.{name} must have exactly the keys {', '.join(keys)}")
    tools = data.get("tools")
    if not isinstance(tools, dict) or not tools:
        raise PolicyError(f"{path}: tools must be a non-empty mapping")
    known = {"languages": set(data["languages"]), "ecosystems": set(data["ecosystems"]),
             "infrastructure": set(data["infrastructure"]), "pipelines": set(data["pipelines"])}
    for name, t in tools.items():
        if not isinstance(t, dict) or tuple(sorted(t)) != tuple(sorted(TOOL_KEYS)):
            raise PolicyError(f"{path}: tools.{name} must have exactly the keys {', '.join(TOOL_KEYS)}")
        if t["kind"] not in TOOL_KINDS:
            raise PolicyError(f"{path}: tools.{name}.kind must be one of {', '.join(TOOL_KINDS)}")
        if t["default"] not in ("all", "none"):
            raise PolicyError(f"{path}: tools.{name}.default must be all or none")
        m = t["match"] or {}
        if len(m) != 1 or not set(m) <= {"uses", "run"}:
            raise PolicyError(f"{path}: tools.{name}.match must be one of uses or run")
        if "run" in m:
            try:
                re.compile(m["run"])
            except re.error as exc:
                raise PolicyError(f"{path}: tools.{name}.match.run: {exc}") from None
        for value, cov in (t["values"] or {}).items():
            if not isinstance(cov, dict) or tuple(sorted(cov)) != tuple(sorted(COVER_KEYS)):
                raise PolicyError(f"{path}: tools.{name}.values.{value} must have exactly the keys {', '.join(COVER_KEYS)}")
            for k in COVER_KEYS:
                unknown = set(cov[k] or []) - known[k]
                if unknown:
                    raise PolicyError(f"{path}: tools.{name}.values.{value}.{k}: unknown {sorted(unknown)}")
        for lid, target in (t["language_ids"] or {}).items():
            if target not in known["languages"] and target not in known["infrastructure"]:
                raise PolicyError(f"{path}: tools.{name}.language_ids.{lid}: unknown {target!r}")
    for k in ("infrastructure", "pipelines"):
        for name, e in data[k].items():
            for rx in e["contains"] or []:
                try:
                    re.compile(rx)
                except re.error as exc:
                    raise PolicyError(f"{path}: {k}.{name}.contains: {exc}") from None
    return Capabilities(languages=data["languages"], ecosystems=data["ecosystems"],
                        infrastructure=data["infrastructure"], pipelines=data["pipelines"], tools=tools,
                        skip_paths=list(data.get("skip_paths") or []), cloud_logins=list(data.get("cloud_logins") or []),
                        build_output=list(data.get("build_output") or []),
                        container_runners=list(data.get("container_runners") or []))


@dataclass(frozen=True)
class Exclusion:
    path: str
    areas: tuple = DEFAULT_EXCLUDED_AREAS


def load_exclusion_entries(harness_home: Path) -> list[Exclusion]:
    """config/coverage-exclusions.yml: the harness repo's path globs (harness_repo:) and the areas each one
    is never a gap in. Every entry needs a path and a why, and may name its areas (EXCLUDED_AREAS; default
    DEFAULT_EXCLUDED_AREAS); any other key is refused, so the file stays one reviewed list. A missing file
    excludes nothing (every gap is reported: the safe side)."""
    path = Path(harness_home) / "config" / EXCLUSIONS_FILE
    if not path.is_file():
        return []
    data = load_yaml(path)
    if not isinstance(data, dict) or data.get("version") != 1 or set(data) != {"version", "harness_repo"}:
        raise PolicyError(f"{path}: must hold exactly version: 1 and harness_repo:")
    entries = data.get("harness_repo")
    if not isinstance(entries, list):
        raise PolicyError(f"{path}: harness_repo must be a list")
    out = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or not {"path", "why"} <= set(e) or set(e) - {"path", "why", "areas"} or \
                not all(isinstance(e[k], str) and e[k].strip() for k in ("path", "why")):
            raise PolicyError(f"{path}: harness_repo[{i}] must have exactly a non-empty path and why (and optional areas)")
        pat = e["path"].strip()
        if pat.startswith("/") or ".." in PurePosixPath(pat).parts or "\\" in pat or pat.strip("*/") == "":
            raise PolicyError(f"{path}: harness_repo[{i}].path {pat!r} must be a repo-relative folder or file glob")
        areas = e.get("areas", list(DEFAULT_EXCLUDED_AREAS))
        if not isinstance(areas, list) or not areas or not all(isinstance(a, str) and a in EXCLUDED_AREAS for a in areas):
            raise PolicyError(f"{path}: harness_repo[{i}].areas must be a non-empty list of {', '.join(EXCLUDED_AREAS)}")
        if len(set(areas)) != len(areas):
            raise PolicyError(f"{path}: harness_repo[{i}].areas has an area listed twice")
        out.append(Exclusion(pat, tuple(areas)))
    return out


def load_exclusions(harness_home: Path) -> list[str]:
    """Every path glob of coverage-exclusions.yml, whatever its areas (load_exclusion_entries)."""
    return [e.path for e in load_exclusion_entries(harness_home)]


# ---------------------------------------------------------------------------------- path helpers


@functools.lru_cache(maxsize=1024)
def _glob_rx(pattern: str) -> re.Pattern:
    """A glob on a repo path: `**` any number of folders, `*` and `?` within one name."""
    p = pattern.strip().lstrip("/")
    out, i = "", 0
    while i < len(p):
        if p.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif p.startswith("**", i):
            out += ".*"
            i += 2
        elif p[i] == "*":
            out += "[^/]*"
            i += 1
        elif p[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(p[i])
            i += 1
    return re.compile(out + r"\Z", re.I)


def glob_match(path: str, pattern: str) -> bool:
    """A pattern with no `/` matches any name in the path (gitattributes style); one with a `/`
    matches from the repo root, a folder pattern also everything below it."""
    pat = pattern.strip().rstrip("/")
    if not pat:
        return False
    if "/" not in pat:
        rx = _glob_rx(pat)
        return any(rx.match(part) for part in PurePosixPath(path).parts)
    return bool(_glob_rx(pat).match(path) or _glob_rx(pat + "/**").match(path))


def _name_match(name: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(name.lower(), str(p).lower()) for p in patterns or [])


def _dir_of(path: str) -> str:
    d = str(PurePosixPath(path).parent)
    return "" if d == "." else d


def _under(path: str, folder: str) -> bool:
    folder = folder.strip("/")
    return folder in ("", ".") or path == folder or path.startswith(folder + "/")


def clean_item(value: str) -> str:
    """A value fit for an identity: lower case, only [a-z0-9._@+-], at most 80 characters."""
    v = _ITEM_BAD.sub("-", str(value).lower().replace("/", "-")).strip("-.")
    return (v or "root")[:80]


def tracked_files(repo_root: Path) -> list[str]:
    """Repo-relative paths: `git ls-files` in a git checkout, else a walk without .git."""
    return _files(repo_root)[0]


def _files(repo_root: Path) -> tuple[list[str], bool]:
    """(paths, from the git index)."""
    repo_root = Path(repo_root)
    if (repo_root / ".git").exists():
        try:
            out = subprocess.run(["git", "-C", str(repo_root), "ls-files", "-z"], capture_output=True, check=True,
                                 timeout=120).stdout
            files = [f for f in out.decode("utf-8", "replace").split("\0") if f]
            return [f for f in files if (repo_root / f).is_file()][:MAX_FILES], True
        except (OSError, subprocess.SubprocessError):
            pass
    files = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for n in sorted(filenames):
            files.append(Path(dirpath, n).relative_to(repo_root).as_posix())
            if len(files) >= MAX_FILES:
                return files, False
    return files, False


def _gitattributes_skips(repo_root: Path) -> list[str]:
    """Patterns .gitattributes marks linguist-vendored or linguist-generated."""
    f = Path(repo_root) / ".gitattributes"
    out = []
    try:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 2 or parts[0].startswith("#"):
            continue
        for attr in parts[1:]:
            name, _, val = attr.partition("=")
            if name in ("linguist-vendored", "linguist-generated") and val.lower() not in ("false", "0"):
                out.append(parts[0])
    return out


def _head(repo_root: Path, path: str) -> str:
    try:
        fd = os.open(Path(repo_root) / path, os.O_RDONLY)
    except OSError:
        return ""
    try:
        return os.read(fd, HEAD_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _read(repo_root: Path, path: str) -> str:
    try:
        return (Path(repo_root) / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------------- inventory 1: holdings


@dataclass
class Holdings:
    files: list = field(default_factory=list)            # every counted path
    languages: dict = field(default_factory=dict)        # language -> [paths]
    ecosystems: dict = field(default_factory=dict)       # ecosystem -> {folder ("" = root) -> [paths]}
    infrastructure: dict = field(default_factory=dict)   # file type -> [paths]
    pipelines: dict = field(default_factory=dict)        # file type -> [paths]
    skipped: int = 0                                     # vendored or generated paths left out
    truncated: bool = False                              # the checkout had MAX_FILES files or more: cut off


def _interpreter(head: str) -> str:
    if not head.startswith("#!"):
        return ""
    words = head.splitlines()[0][2:].split()
    if not words:
        return ""
    prog = PurePosixPath(words[0]).name
    if prog == "env":
        rest = [w for w in words[1:] if not w.startswith("-")]
        prog = rest[0] if rest else ""
    return prog.lower()


def holdings(repo_root: Path, caps: Capabilities, exclude=()) -> Holdings:
    repo_root = Path(repo_root)
    files, from_git = _files(repo_root)
    skips = list(caps.skip_paths) + list(exclude or ()) + _gitattributes_skips(repo_root)
    if not from_git:
        skips += list(caps.build_output)
    h = Holdings(truncated=len(files) >= MAX_FILES)
    by_ext, by_name, by_interp = {}, {}, {}
    for lang, e in caps.languages.items():
        for x in e["extensions"] or []:
            by_ext.setdefault(str(x).lower(), lang)
        for n in e["filenames"] or []:
            by_name.setdefault(str(n), lang)
        for i in e["interpreters"] or []:
            by_interp.setdefault(str(i).lower(), lang)
    for path in files:
        if any(glob_match(path, s) for s in skips):
            h.skipped += 1
            continue
        h.files.append(path)
        p = PurePosixPath(path)
        name, ext = p.name, p.suffix.lower()
        lang = by_name.get(name) or by_ext.get(ext)
        if not lang and not ext:
            interp = _interpreter(_head(repo_root, path))
            lang = by_interp.get(interp) or by_interp.get(interp.rstrip("0123456789.")) if interp else None
        if lang:
            h.languages.setdefault(lang, []).append(path)
        for eco, e in caps.ecosystems.items():
            if _name_match(name, e["manifests"]) or any(glob_match(path, g) for g in e["paths"] or []):
                h.ecosystems.setdefault(eco, {}).setdefault(_dir_of(path), []).append(path)
        for ftype in infrastructure_types(path, lambda: _head(repo_root, path), caps):
            h.infrastructure.setdefault(ftype, []).append(path)
        for ftype, e in caps.pipelines.items():
            hit = any(glob_match(path, g) for g in e["paths"] or [])
            if hit and e["contains"]:
                head = _head(repo_root, path)
                hit = all(re.search(rx, head) for rx in e["contains"])
            if hit:
                h.pipelines.setdefault(ftype, []).append(path)
    return h


def infrastructure_types(path: str, head, caps: Capabilities) -> list[str]:
    """The infrastructure file types (capabilities.yml) a path is: by extension or file name, then by the
    `contains` signatures on its first HEAD_BYTES. head: the text, or a callable that reads it (only when a
    signature needs it). Also used by the bot pull request guard (botpr.excluded_manifest_problem)."""
    p = PurePosixPath(path)
    name, ext = p.name, p.suffix.lower()
    out, text = [], None
    for ftype, e in caps.infrastructure.items():
        hit = ext in [str(x).lower() for x in e["extensions"] or []] or _name_match(name, e["filenames"])
        if hit and e["contains"]:
            if text is None:
                text = (head() if callable(head) else str(head or ""))[:HEAD_BYTES]
            hit = all(re.search(rx, text) for rx in e["contains"])
        if hit:
            out.append(ftype)
    return out


ENTRY_SOURCE_EXT = (".cs", ".vb", ".fs")   # the sources the entry-point area reads


# --------------------------------------------------------------------------- inventory 2: coverage


@dataclass
class Use:
    """One tool run found in a workflow (or a setting), with what it covers."""
    tool: str
    kind: str
    covers: dict                       # COVER_KEYS -> set of names
    scope: list | None = None          # repo-relative folders or files; None = the whole repo
    owner: str = "repo"                # repo: the repo's own workflow or setting; harness: a harness workflow
    where: str = ""                    # the workflow file (repo path, or harness:<file>)


@dataclass
class Coverage:
    uses: list = field(default_factory=list)
    dependabot: dict = field(default_factory=dict)   # ecosystem -> [folder specs ("" = root, globs allowed)]
    dependabot_file: str = ""
    callers: set = field(default_factory=set)        # repo workflows that call a harness workflow
    workflows: list = field(default_factory=list)    # repo workflow paths read
    unresolved: list = field(default_factory=list)   # settings that could not be read (plain words)
    incomplete: list = field(default_factory=list)   # called workflows of this repo or the harness that could not be read
    harness_unreadable: list = field(default_factory=list)  # harness workflows called with no harness workflows folder
    harness_dirs: list = field(default_factory=list)  # where the harness's reusable workflows were read from


def harness_workflow_dirs(harness_home: Path) -> list[Path]:
    """Where the pinned harness's reusable workflows are: $HARNESS_WORKFLOWS_DIR, <home>/workflows,
    or the repo layout <home>/../.github/workflows."""
    out = []
    env = os.environ.get("HARNESS_WORKFLOWS_DIR", "").strip()
    if env:
        out.append(Path(env))
    out += [Path(harness_home) / "workflows", Path(harness_home).parent / ".github" / "workflows"]
    return [d for d in out if d.is_dir()]


# Where the harness's reusable workflows are looked for, in plain words (the ERROR detail names them).
HARNESS_WORKFLOWS_LOOKED = ("$HARNESS_WORKFLOWS_DIR", "<harness home>/workflows (the harness image ships them)",
                            "<harness home>/../.github/workflows (the harness repo)")
# The outcome of the nightly's fallback checkout of the harness's workflows (repo-nightly sets it).
CHECKOUT_ENV = "HARNESS_WORKFLOWS_CHECKOUT"


def _load_wf(path: Path) -> dict | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return data if isinstance(data, dict) else None


def _triggers(wf: dict) -> set:
    on = wf.get("on", wf.get(True))   # YAML 1.1 reads a bare `on` key as true
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


class _Ctx:
    """What a value in a workflow can be resolved against."""

    def __init__(self, env: dict, inputs: dict, matrix: dict):
        self.env, self.inputs, self.matrix = env, inputs, matrix

    def expr(self, text: str):
        """`a || 'b'` style expressions: inputs.*, env.*, matrix.* (a list), quoted literals.
        None when it cannot be told."""
        for operand in [x.strip() for x in text.split("||")]:
            if re.fullmatch(r"'[^']*'", operand):
                if operand[1:-1]:
                    return operand[1:-1]
                continue
            m = re.fullmatch(r"(inputs|env|matrix)\.([A-Za-z0-9_-]+)", operand)
            if not m:
                return None
            src = {"inputs": self.inputs, "env": self.env, "matrix": self.matrix}[m.group(1)]
            v = src.get(m.group(2))
            if v not in (None, "", []):
                return v
        return None

    def value(self, text) -> list | None:
        """A string with ${{ }} parts resolved: a list (a matrix value gives several), None if unknown."""
        text = "" if text is None else str(text)
        found = _EXPR.search(text)
        if not found:
            return [text]
        v = self.expr(found.group(1))
        if v is None:
            return None
        values = v if isinstance(v, list) else [v]
        out = []
        for one in values:
            rest = self.value(text[:found.start()] + str(one) + text[found.end():])
            if rest is None:
                return None
            out += rest
        return out

    def shell(self, token: str) -> str | None:
        """$VAR and ${VAR} from the step's environment; None if a variable is unknown."""
        bad = []

        def sub(m):
            name = m.group(1)
            if name in HOME_VARS:
                return "\0home"
            if name in REPO_VARS:
                return "\0repo"
            if name in self.env and self.env[name] is not None:
                return str(self.env[name])
            bad.append(name)
            return ""
        out = _SHELL_VAR.sub(sub, token)
        return None if bad else out


def _env_of(*maps, ctx: _Ctx) -> dict:
    env = dict(ctx.env)
    for m in maps:
        for k, v in (m or {}).items():
            vals = _Ctx(env, ctx.inputs, ctx.matrix).value(v)
            env[str(k)] = vals[0] if vals and len(vals) == 1 else None
    return env


def _matrix(job: dict) -> dict:
    m = ((job.get("strategy") or {}).get("matrix")) or {}
    if not isinstance(m, dict):
        return {}
    out = {k: [str(x) for x in v] for k, v in m.items() if isinstance(v, list) and k not in ("include", "exclude")}
    for inc in m.get("include") or []:
        if isinstance(inc, dict):
            for k, v in inc.items():
                out.setdefault(str(k), [])
                if str(v) not in out[str(k)]:
                    out[str(k)].append(str(v))
    return out


def _commands(run: str) -> list[str]:
    text = re.sub(r"\\\r?\n", " ", str(run or ""))
    return [c.strip() for c in text.splitlines() if c.strip() and not c.strip().startswith("#")]


def _tokens(cmd: str) -> list[str]:
    try:
        toks = shlex.split(cmd, comments=False, posix=True)
    except ValueError:
        toks = cmd.split()
    out = []
    for t in toks:
        out += _tokens(t) if re.search(r"\s", t) and t != cmd else [t]
    return out


# Container runner options that take a value (the image is the first word after the options).
_RUN_VALUE_OPTS = frozenset({"-v", "--volume", "-w", "--workdir", "-e", "--env", "--env-file", "--name", "--entrypoint",
                             "-u", "--user", "--network", "--net", "--platform", "--mount", "-p", "--publish", "-l",
                             "--label", "--add-host", "--cpus", "-m", "--memory", "--pull", "-h", "--hostname",
                             "--security-opt", "--cap-add", "--cap-drop", "--tmpfs", "--ulimit", "--cidfile", "--device"})
_SPLIT_COMMANDS = re.compile(r"&&|\|\||;|\||\(|\b(?:ba)?sh\s+-c\s+")


def _image_name(token: str) -> str:
    """A container image as the tool it runs: $TOOL_IMAGE, ${TOOL_IMAGE}, registry/tool:tag -> tool."""
    t = token.strip("${}\"'")
    t = t.split("@")[0].rsplit("/", 1)[-1].split(":")[0].lower()
    return re.sub(r"[_-]image$", "", t).replace("_", "-")


def _heads(cmd: str, runners=()) -> list[str]:
    """Where a program starts in one command line: its start, after && || ; | ( and sh -c, and for
    a container run (`<runner> run ... <image>`) its image, read as the tool's name followed by the tool's arguments.
    A tool's name anywhere else (a folder, an output file, a report parser) is not a run of it."""
    heads = []
    for part in _SPLIT_COMMANDS.split(cmd):
        part = part.strip().lstrip("'\"").strip()
        if not part:
            continue
        heads.append(part)
        toks = _tokens(part)
        if len(toks) > 2 and PurePosixPath(toks[0]).name in runners and toks[1] == "run":
            i = 2
            while i < len(toks) and toks[i].startswith("-"):
                i += 2 if toks[i] in _RUN_VALUE_OPTS else 1
            if i < len(toks):
                heads.append(" ".join([_image_name(toks[i])] + toks[i + 1:]))
    return heads


def _flag_values(tokens: list[str], flags) -> list[str]:
    """Values of an option (repeatable; `--opt a b` takes values until the next option; `--opt=a`)."""
    out, i, flags = [], 0, tuple(flags)
    while i < len(tokens):
        t = tokens[i]
        hit = next((f for f in flags if t == f or t.startswith(f + "=")), None)
        if hit:
            if t.startswith(hit + "="):
                out.append(t[len(hit) + 1:])
            else:
                i += 1
                while i < len(tokens) and not tokens[i].startswith("-"):
                    out.append(tokens[i])
                    i += 1
                continue
        i += 1
    return out


def _mounts(tokens: list[str], ctx: _Ctx) -> dict:
    """docker -v SRC:DST mounts of the repo or the harness tree: DST -> "\\0repo" | "\\0home"."""
    out = {}
    for v in _flag_values(tokens, ("-v", "--volume")):
        src, _, rest = v.partition(":")
        dst = rest.split(":")[0]
        s = ctx.shell(src)
        if s in ("\0repo", ".", "\0repo/") and dst:
            out[dst.rstrip("/")] = "\0repo"
        elif s and s.startswith("\0home") and dst:
            out[dst.rstrip("/")] = "\0home"
    return out


def _resolve_path(raw: str, ctx: _Ctx, mounts: dict, repo_root: Path, harness_home: Path):
    """("repo", rel) | ("home", Path) | (None, why)."""
    v = ctx.shell(raw)
    if v is None:
        return None, f"unknown variable in {raw!r}"
    for dst, what in sorted(mounts.items(), key=lambda x: -len(x[0])):
        if v == dst or v.startswith(dst + "/"):
            v = what + v[len(dst):]
            break
    if v.startswith("\0repo"):
        return "repo", v[len("\0repo"):].strip("/") or "."
    if v.startswith("\0home"):
        return "home", Path(harness_home) / v[len("\0home"):].lstrip("/")
    if v.startswith("/"):
        return None, f"{raw!r} is outside the repo"
    return "repo", str(PurePosixPath(v)).strip("/") or "."


def _empty_cover() -> dict:
    return {k: set() for k in COVER_KEYS}


def _add_cover(acc: dict, cov: dict) -> None:
    for k in COVER_KEYS:
        acc[k] |= set(cov.get(k) or [])


def _rule_file_cover(paths: list[Path], tool: dict, caps: Capabilities) -> dict:
    acc = _empty_cover()
    ids = {str(k).lower(): v for k, v in (tool["language_ids"] or {}).items()}
    files = []
    for p in paths:
        if p.is_dir():
            files += sorted(x for x in p.rglob("*") if x.suffix.lower() in (".yml", ".yaml") and x.is_file())
        elif p.is_file():
            files.append(p)
    for f in files:
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        for rule in (data or {}).get("rules") or [] if isinstance(data, dict) else []:
            for lid in (rule or {}).get("languages") or [] if isinstance(rule, dict) else []:
                target = ids.get(str(lid).lower())
                if target in caps.languages:
                    acc["languages"].add(target)
                elif target in caps.infrastructure:
                    acc["infrastructure"].add(target)
    return acc


def _value_cover(tool: dict, values: list[str]) -> tuple[dict, list[str]]:
    acc, unknown = _empty_cover(), []
    table = tool["values"] or {}
    for v in values:
        key = str(v).strip().lower()
        if key in table:
            _add_cover(acc, table[key])
        else:
            unknown.append(str(v))
    return acc, unknown


def _all_cover(tool: dict) -> dict:
    acc = _empty_cover()
    for cov in (tool["values"] or {}).values():
        _add_cover(acc, cov)
    return acc


def _split_list(value: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", str(value or "").strip()) if x]


# A job or step that runs only in the harness repo itself (`if: ... env.HARNESS_CENTRAL == '1'`, set
# from GitHub's own contexts): what it runs covers nothing in any other repo that calls the workflow.
_CENTRAL_ONLY = re.compile(r"""\bHARNESS_CENTRAL\s*==\s*['"]1['"]""")


def _central_only(node: dict) -> bool:
    return bool(_CENTRAL_ONLY.search(str(node.get("if") or "")))


class _Reader:
    def __init__(self, repo_root: Path, harness_home: Path, caps: Capabilities, app_env: dict, harness_repo: str,
                 central: bool = False):
        self.repo_root, self.harness_home, self.caps = Path(repo_root), Path(harness_home), caps
        self.app_env, self.harness_repo, self.central = app_env, harness_repo.lower(), bool(central)
        self.cov = Coverage()
        self.hdirs = harness_workflow_dirs(harness_home)
        self.cov.harness_dirs = [str(d) for d in self.hdirs]
        self._seen = set()

    # ----------------------------------------------------------------- reusable workflow references
    def _resolve_uses(self, uses: str):
        """(doc, owner, where) for a reusable workflow reference, or (None, None, why)."""
        uses = str(uses).strip()
        if uses.startswith("./"):
            path = self.repo_root / uses[2:].split("@")[0]
            doc = _load_wf(path)
            return (doc, "repo", uses[2:]) if doc else (None, "repo", f"{uses}: not found")
        m = re.fullmatch(r"([^/\s]+/[^/\s]+)/\.github/workflows/([^@/\s]+)@\S+", uses)
        if not m:
            return None, None, f"{uses}: not a workflow reference"
        if self.harness_repo and m.group(1).lower() != self.harness_repo:
            return None, None, f"{uses}: a workflow outside this repo and the harness"
        for d in self.hdirs:
            doc = _load_wf(d / m.group(2))
            if doc:
                return doc, "harness", f"harness:{m.group(2)}"
        if not self.hdirs:
            self.cov.harness_unreadable.append(m.group(2))
            return None, "harness", f"{uses}: no harness workflows folder here to read {m.group(2)} from"
        return None, "harness", f"{uses}: the harness workflow {m.group(2)} could not be read"

    def walk(self, wf: dict, where: str, owner: str, inputs: dict, depth: int = 0) -> bool:
        """Record the tool runs of one workflow. True when it calls a harness workflow."""
        key = (where, json.dumps(inputs, sort_keys=True, default=str))
        if key in self._seen or depth > 4:
            return False
        self._seen.add(key)
        defaults = {}
        on = wf.get("on", wf.get(True))
        if isinstance(on, dict) and isinstance(on.get("workflow_call"), dict):
            for name, spec in ((on["workflow_call"] or {}).get("inputs") or {}).items():
                if isinstance(spec, dict) and spec.get("default") is not None:
                    defaults[str(name)] = str(spec["default"])
        inputs = {**defaults, **inputs}
        base = _Ctx(dict(self.app_env), inputs, {})
        wenv = _env_of(wf.get("env"), ctx=base)
        calls_harness = False
        for job in (wf.get("jobs") or {}).values():
            if not isinstance(job, dict) or (_central_only(job) and not self.central):
                continue
            matrix = _matrix(job)
            jctx = _Ctx(wenv, inputs, matrix)
            jenv = _env_of(job.get("env"), ctx=jctx)
            if job.get("uses"):
                doc, howner, w = self._resolve_uses(job["uses"])
                if doc is None:
                    # A workflow of this repo or the harness that cannot be read: what it runs is not
                    # known, so the comparison leaves out every gap a tool could close (no invented gaps).
                    (self.cov.incomplete if howner else self.cov.unresolved).append(f"{where}: {w}")
                    continue
                with_ = {}
                for k, v in (job.get("with") or {}).items():
                    vals = jctx.value(v)
                    if vals and len(vals) == 1:
                        with_[str(k)] = vals[0]
                if howner == "harness":
                    calls_harness = True
                self.walk(doc, w, "harness" if howner == "harness" or owner == "harness" else "repo", with_, depth + 1)
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict) or (_central_only(step) and not self.central):
                    continue
                sctx = _Ctx(_env_of(step.get("env"), ctx=_Ctx(jenv, inputs, matrix)), inputs, matrix)
                if step.get("uses"):
                    self._step_uses(step, sctx, owner, where)
                if step.get("run"):
                    self._step_run(str(step["run"]), sctx, owner, where)
        return calls_harness

    def _step_uses(self, step: dict, ctx: _Ctx, owner: str, where: str) -> None:
        uses = str(step["uses"]).split("@")[0].strip().lower()
        for name, tool in self.caps.tools.items():
            prefix = str((tool["match"] or {}).get("uses") or "").lower()
            if not prefix or not (uses == prefix or uses.startswith(prefix + "/")):
                continue
            key = (tool["setting"] or {}).get("input")
            raw = (step.get("with") or {}).get(key) if key else None
            if raw in (None, ""):
                cov = _all_cover(tool) if tool["default"] == "all" else _empty_cover()
            else:
                vals = ctx.value(raw)
                if vals is None:
                    self.cov.unresolved.append(f"{where}: {name} {key} {raw!r} cannot be read")
                    continue
                cov, unknown = _value_cover(tool, [x for v in vals for x in _split_list(v)])
                if unknown:
                    self.cov.unresolved.append(f"{where}: {name} {key}: not in the capability table: {', '.join(unknown)}")
            self.cov.uses.append(Use(name, tool["kind"], cov, None, owner, where))

    def _step_run(self, run: str, ctx: _Ctx, owner: str, where: str) -> None:
        for cmd in _commands(run):
            heads = _heads(cmd, self.caps.container_runners)
            for name, tool in self.caps.tools.items():
                rx = (tool["match"] or {}).get("run")
                for head in [h for h in heads if rx and re.match(rx, h)]:
                    self._tool_run(name, tool, head, _mounts(_tokens(cmd), ctx), ctx, owner, where)

    def _tool_run(self, name: str, tool: dict, head: str, mounts: dict, ctx: _Ctx, owner: str, where: str) -> None:
        toks = _tokens(head)
        flag = (tool["setting"] or {}).get("flag")
        values = _flag_values(toks, (flag,)) if flag else []
        cov = _empty_cover()
        if not values:
            if tool["default"] == "all":
                cov = _all_cover(tool)
        for v in values:
            vv = ctx.shell(v)
            if vv is None:
                self.cov.unresolved.append(f"{where}: {name} {flag} {v!r} cannot be read")
                continue
            if str(vv).lower() in (tool["values"] or {}):
                _add_cover(cov, tool["values"][str(vv).lower()])
            elif tool["rule_files"] and not re.match(r"^[a-z]/", vv):
                kind, p = _resolve_path(v, ctx, mounts, self.repo_root, self.harness_home)
                if kind == "repo":
                    _add_cover(cov, _rule_file_cover([self.repo_root / p], tool, self.caps))
                elif kind == "home":
                    _add_cover(cov, _rule_file_cover([p], tool, self.caps))
                else:
                    self.cov.unresolved.append(f"{where}: {name} {flag} {v!r}: {p}")
            else:
                self.cov.unresolved.append(f"{where}: {name} {flag} {v!r}: not in the capability table")
        scope = None
        if tool["scope_flags"]:
            targets = _flag_values(toks, tool["scope_flags"])
            if targets:
                scope = []
                for t in targets:
                    kind, p = _resolve_path(t, ctx, mounts, self.repo_root, self.harness_home)
                    if kind == "repo":
                        scope.append(p)
                    elif kind is None and "unknown variable" in str(p):
                        self.cov.unresolved.append(f"{where}: {name} scope {t!r} cannot be read")
        if scope == []:
            return              # pointed only outside the repo (a canary file, the harness tree)
        self.cov.uses.append(Use(name, tool["kind"], cov, scope, owner, where))

    def dependabot(self) -> None:
        for n in ("dependabot.yml", "dependabot.yaml"):
            f = self.repo_root / ".github" / n
            if f.is_file():
                self.cov.dependabot_file = f".github/{n}"
                doc = _load_wf(f) or {}
                for u in doc.get("updates") or []:
                    if not isinstance(u, dict) or not u.get("package-ecosystem"):
                        continue
                    dirs = [u["directory"]] if u.get("directory") else []
                    dirs += [str(d) for d in u.get("directories") or []]
                    self.cov.dependabot.setdefault(str(u["package-ecosystem"]).lower(), []).extend(
                        str(d).strip().strip("/") for d in dirs)
                return


def coverage(repo_root: Path, harness_home: Path, caps: Capabilities, app_env: dict | None = None,
             default_setup=None, harness_repo: str = "", central: bool = False) -> Coverage:
    """Inventory 2. default_setup: the code scanning default setup's languages (None: not read).
    central: the repo is the harness repo, so its central-only jobs and steps count."""
    r = _Reader(repo_root, harness_home, caps, dict(app_env or {}), harness_repo, central)
    wdir = Path(repo_root) / ".github" / "workflows"
    for f in sorted(list(wdir.glob("*.yml")) + list(wdir.glob("*.yaml"))) if wdir.is_dir() else []:
        rel = f.relative_to(repo_root).as_posix()
        r.cov.workflows.append(rel)
        doc = _load_wf(f)
        if doc is None:
            r.cov.unresolved.append(f"{rel}: not readable as a workflow")
            continue
        if not (_triggers(doc) - {"workflow_call"}):
            continue                     # runs only when called: counted through its caller
        if r.walk(doc, rel, "repo", {}):
            r.cov.callers.add(rel)
    if default_setup:
        for name, tool in caps.tools.items():
            if (tool["setting"] or {}).get("input") == "languages" and tool["kind"] == "code-scanning":
                cov, _ = _value_cover(tool, [str(x) for x in default_setup])
                r.cov.uses.append(Use(name, tool["kind"], cov, None, "repo", "code scanning default setup"))
                break
    r.dependabot()
    return r.cov


# ------------------------------------------------------------------------------------ comparison


@dataclass
class Report:
    gaps: list = field(default_factory=list)
    items: int = 0                       # inventory items compared
    holdings: Holdings | None = None
    coverage: Coverage | None = None


def _covered(path: str, uses: list, key: str, name: str) -> bool:
    for u in uses:
        if name in u.covers[key] and (u.scope is None or any(_under(path, s) for s in u.scope)):
            return True
    return False


def _supporting(caps: Capabilities, key: str, name: str, kinds=None) -> list[str]:
    return sorted(t for t, tool in caps.tools.items() if (kinds is None or tool["kind"] in kinds)
                  and any(name in (cov.get(key) or []) for cov in (tool["values"] or {}).values()))


def _repo_where(uses: list, tools: list) -> list[str]:
    return sorted({u.where for u in uses if u.tool in tools and u.owner == "repo"})


def _dependabot_covers(specs: list, folder: str, recursive: bool) -> bool:
    for s in specs:
        s = s.strip("/")
        if any(ch in s for ch in "*?["):
            if _glob_rx(s).match(folder) or (recursive and _glob_rx(s + "/**").match(folder)):
                return True
        elif folder == s or (recursive and _under(folder, s)):
            return True
    return False


def compare(h: Holdings, c: Coverage, caps: Capabilities, repo_root: Path, app=None, excluded=()) -> Report:
    """excluded: the harness repo's exclusions (load_exclusion_entries; a plain glob string applies to
    DEFAULT_EXCLUDED_AREAS). Each one leaves its paths out of the areas it names only."""
    rep = Report(holdings=h, coverage=c)
    excluded = tuple(x if isinstance(x, Exclusion) else Exclusion(str(x)) for x in (excluded or ()))

    def kept_in(area: str):
        pats = tuple(x.path for x in excluded if area in x.areas)
        return lambda path: not any(glob_match(path, p) for p in pats)
    kept = kept_in("ecosystem")
    gaps = rep.gaps
    min_files = getattr(getattr(app, "coverage", None), "min_files", 3) if app is not None else 3
    code_uses = [u for u in c.uses if u.kind == "code-scanning"]
    # A called workflow that could not be read: what the tools cover is not known, so only the
    # gaps no tool closes are compared (Dependabot entries, build scope, tests).
    known = not c.incomplete
    # Languages (and, below the threshold, folders with files only the secrets scan sees).
    small = {}
    for lang in sorted(h.languages) if known else []:
        if caps.languages[lang]["kind"] != "programming":
            continue
        paths = sorted(h.languages[lang])
        rep.items += 1
        open_ = [p for p in paths if not _covered(p, code_uses, "languages", lang)]
        if not open_:
            continue
        tools = _supporting(caps, "languages", lang, ("code-scanning",))
        where = _repo_where(c.uses, tools)
        if len(paths) >= min_files:
            gaps.append(Gap("language", clean_item(lang), NEEDS["language"], open_[:MAX_PATHS], len(open_), tools,
                            bool(where), where, f"{len(open_)} {lang} files and no code scan that reads {lang}"))
        else:
            for p in open_:
                small.setdefault((PurePosixPath(p).parts[0] if len(PurePosixPath(p).parts) > 1 else "", lang), []).append(p)
    for (folder, lang), paths in sorted(small.items()):
        tools = _supporting(caps, "languages", lang, ("code-scanning",))
        where = _repo_where(c.uses, tools)
        gaps.append(Gap("files", f"{clean_item(folder or 'root')}:{clean_item(lang)}", NEEDS["files"], paths[:MAX_PATHS],
                        len(paths), tools, bool(where), where,
                        f"{lang} files in {folder or 'the repo root'} that only the secrets scan reads"))
    # Ecosystems: a Dependabot entry for every folder with a manifest, and a gate for every
    # ecosystem with known-vulnerability data.
    gate_uses = [u for u in c.uses if u.kind in ("dependency-gate", "infrastructure")]
    for eco in sorted(h.ecosystems):
        folders = {d: [p for p in ps if kept(p)] for d, ps in h.ecosystems[eco].items()}
        folders = {d: ps for d, ps in folders.items() if ps}
        if not folders:
            continue
        e = caps.ecosystems[eco]
        rep.items += 1
        specs = c.dependabot.get(eco, [])
        missing = sorted(d for d in folders if not _dependabot_covers(specs, d, bool(e["recursive"])))
        if missing:
            paths = [p for d in missing for p in sorted(folders[d])]
            gaps.append(Gap("ecosystem", clean_item(eco), "dependabot", paths[:MAX_PATHS], len(missing), ["dependabot"], True,
                            [c.dependabot_file] if c.dependabot_file else [],
                            f"{len(missing)} folders with {eco} manifests and no Dependabot entry for them"))
        if known and e["advisories"] and not any(eco in u.covers["ecosystems"] for u in gate_uses):
            tools = _supporting(caps, "ecosystems", eco, ("dependency-gate", "infrastructure"))
            where = _repo_where(c.uses, tools)
            paths = [p for d in sorted(folders) for p in sorted(folders[d])]
            gaps.append(Gap("ecosystem", clean_item(eco), "gate", paths[:MAX_PATHS], len(folders), tools, bool(where), where,
                            f"no gate checks {eco} packages for known vulnerabilities"))
    # Infrastructure files: a scan for the type, pointed at the folder they are in.
    infra_uses = [u for u in c.uses if u.kind in ("infrastructure", "code-scanning")]
    infra_kept = kept_in("infrastructure")
    for ftype in sorted(h.infrastructure) if known else []:
        paths = sorted(p for p in h.infrastructure[ftype] if infra_kept(p))
        if not paths:
            continue
        rep.items += 1
        open_ = [p for p in paths if not _covered(p, infra_uses, "infrastructure", ftype)]
        if not open_:
            continue
        tools = _supporting(caps, "infrastructure", ftype)
        typed = [u for u in infra_uses if ftype in u.covers["infrastructure"]]
        where = _repo_where(c.uses, tools)
        if typed:
            scopes = sorted({s for u in typed for s in (u.scope or [])})
            detail = f"{len(open_)} {ftype} files outside the scanned folders ({', '.join(scopes) or 'none'})"
            in_repo = True
            where = sorted(set(where) | {u.where for u in typed if u.owner == "repo"})
        else:
            detail = f"{len(open_)} {ftype} files and no infrastructure scan that reads {ftype}"
            in_repo = bool(where)
        gaps.append(Gap("infrastructure", clean_item(ftype), NEEDS["infrastructure"], open_[:MAX_PATHS], len(open_), tools,
                        in_repo, where, detail))
    # Pipelines: CI files of other systems, composite actions, and workflows that hold secrets or
    # log in to a cloud without calling a harness workflow.
    pipe_uses = c.uses
    for ptype in sorted(h.pipelines) if known else []:
        paths = sorted(h.pipelines[ptype])
        if all(p in c.workflows for p in paths):
            paths = [p for p in paths if p not in c.callers and _workflow_holds_secrets(repo_root, p, caps)]
        if not paths:
            continue
        rep.items += 1
        open_ = [p for p in paths if not _covered(p, pipe_uses, "pipelines", ptype)]
        if not open_:
            continue
        tools = _supporting(caps, "pipelines", ptype)
        where = _repo_where(c.uses, tools)
        gaps.append(Gap("pipeline", clean_item(ptype), NEEDS["pipeline"], open_[:MAX_PATHS], len(open_), tools, bool(where),
                        where, f"{len(open_)} {ptype} files that no pipeline scan reads"))
    if app is not None:
        rep.items += _build_scope(gaps, h, repo_root, app, kept_in("build-scope"))
        rep.items += _critical_paths(gaps, h, repo_root, app, caps)
        rep.items += _entry_points(gaps, h, repo_root, app, kept_in("entry-point"))
    gaps.sort(key=lambda g: (AREAS.index(g.area), g.item, g.needs))
    return rep


def _workflow_holds_secrets(repo_root: Path, path: str, caps: Capabilities) -> bool:
    text = _read(repo_root, path)
    if _SECRET_REF.search(text):
        return True
    for login in caps.cloud_logins:
        if re.search(r"uses:\s*['\"]?" + re.escape(login) + r"@", text, re.I):
            return True
    return False


def _build_scope(gaps: list, h: Holdings, repo_root: Path, app, kept=lambda p: True) -> int:
    """Projects and solutions the build never sees (app.yml solution and projects_not_built). kept(path)
    False: an excluded path (coverage-exclusions.yml), never reported here."""
    from . import scanners
    sln = getattr(app, "solution", "")
    if not sln or not (Path(repo_root) / sln).is_file():
        return 0
    def read_text(p):
        return _read(repo_root, p)
    files = h.files
    outside = scanners.projects_outside_solution(files, sln, read_text, getattr(app, "projects_not_built", ()))
    for p in [p for p in outside if kept(p)]:
        gaps.append(Gap("build-scope", clean_item(p), NEEDS["build-scope"], [p], 1, [], True, [],
                        "a project outside the app.yml solution: never restored, audited, analysed or tested"))
    for p in files:
        if p.lower().endswith(_SOLUTION_EXT) and p != sln and kept(p):
            gaps.append(Gap("build-scope", clean_item(p), NEEDS["build-scope"], [p], 1, [], True, [],
                            "a solution app.yml does not name: nothing builds or tests it"))
    # Test projects of the solution that no app.yml test_globs pattern matches: their tests never run.
    sln_dir = _dir_of(sln)

    def from_sln(rel):
        return str(PurePosixPath(sln_dir) / rel) if sln_dir else rel
    sec, unit = scanners.test_projects(read_text(sln), lambda rel: read_text(scanners.norm_path(from_sln(rel))),
                                       getattr(app, "security_test_projects", ()))
    globs = list(getattr(app, "test_globs", []) or [])
    for p in sorted(set(sec) | set(unit)):
        rel = scanners.norm_path(from_sln(p))
        root_rel = app.from_root(rel) if _under(rel, app.root) else rel
        if globs and not any(_glob_rx(g).match(root_rel) for g in globs):
            gaps.append(Gap("build-scope", clean_item(rel), "test-globs", [rel], 1, [], True, [],
                            "a test project no app.yml test_globs pattern matches: its tests never run"))
    return 1


def _critical_paths(gaps: list, h: Holdings, repo_root: Path, app, caps: Capabilities) -> int:
    paths = list(getattr(app, "critical_paths", ()) or ())
    if not paths:
        return 0
    source = [p for lang, ps in h.languages.items() if caps.languages[lang]["kind"] == "programming" for p in ps]
    texts = {}

    def text(p):
        if p not in texts:
            texts[p] = _read(repo_root, p)
        return texts[p]
    for cp in paths:
        code = []
        for p in sorted(h.files):
            rel = app.from_root(p) if hasattr(app, "from_root") and _under(p, app.root) else None
            if rel is None or not any(glob_match(rel, g) for g in cp.files):
                continue
            if all(re.search(rx, text(p)) for rx in cp.contains or ()):
                code.append(p)
        if not code:
            continue
        trait = re.compile(_CRITICAL_TRAIT.format(name=re.escape(cp.name)))
        if any(trait.search(text(p)) for p in source):
            continue
        gaps.append(Gap("critical-path", clean_item(cp.name), NEEDS["critical-path"], code[:MAX_PATHS], len(code), [], True,
                        [cp.example] if cp.example else [],
                        f'code for the critical path {cp.name} and no test marked [Trait("Harness", "critical:{cp.name}")]'))
    return len(paths)


def _entry_points(gaps: list, h: Holdings, repo_root: Path, app, kept=lambda p: True) -> int:
    """Controllers and application services no test file names (phase 1: a name reference search).
    kept(path) False: an excluded source file (coverage-exclusions.yml), never reported here."""
    projects = [p for p in h.files if p.lower().endswith(_PROJECT_EXT)]
    if not projects:
        return 0
    test_dirs = [_dir_of(p) for p in projects if _TEST_SDK.search(_read(repo_root, p))]
    code_dirs = sorted((_dir_of(p) for p in projects if _dir_of(p) not in test_dirs), key=len, reverse=True)
    sources = [p for p in h.files if PurePosixPath(p).suffix.lower() in ENTRY_SOURCE_EXT]
    tests = [p for p in sources if any(_under(p, d) for d in test_dirs)]
    test_text = "\n".join(_read(repo_root, p) for p in tests)
    found = {}
    for p in sources:
        if p in tests or not kept(p):
            continue
        for name in _ENTRY_CLASS.findall(_read(repo_root, p)):
            if not re.search(r"\b" + re.escape(name) + r"\b", test_text):
                owner = next((d for d in code_dirs if _under(p, d)), "")
                found.setdefault(owner, []).append(p)
    for owner, paths in sorted(found.items()):
        name = PurePosixPath(owner).name if owner else "root"
        gaps.append(Gap("entry-point", clean_item(name), NEEDS["entry-point"], sorted(set(paths))[:MAX_PATHS], len(paths), [],
                        True, [], f"{len(paths)} controllers or application services in {owner or 'the repo root'} "
                                  "that no test project names"))
    return 1 if sources else 0


# ------------------------------------------------------------------------------------ entry points


def inventory(repo_root: Path, harness_home: Path, app=None, *, default_setup=None, harness_repo: str = "",
              central: bool = False) -> Report:
    """Both inventories and their comparison. central: the repo is the harness repo itself (its
    coverage-exclusions.yml paths apply, and its central-only workflow steps count)."""
    caps = load_capabilities(harness_home)
    excluded = load_exclusion_entries(harness_home) if central else []
    exclude = getattr(getattr(app, "coverage", None), "exclude", ()) if app is not None else ()
    h = holdings(repo_root, caps, exclude)
    app_env = {}
    if app is not None:
        from . import app as app_mod
        for line in app_mod.env_lines(app):
            k, _, v = line.partition("=")
            app_env[k] = v
    c = coverage(repo_root, harness_home, caps, app_env, default_setup, harness_repo, central=central)
    return compare(h, c, caps, repo_root, app, excluded)


def find_gaps(repo_root: Path, harness_home: Path, app=None, *, default_setup=None, harness_repo: str = "",
              central: bool = False) -> list:
    """Every Gap in the checkout at repo_root against the coverage it configures."""
    return inventory(repo_root, harness_home, app, default_setup=default_setup, harness_repo=harness_repo,
                     central=central).gaps


HARNESS_UNREADABLE = "harness_workflows_unreadable"


def harness_unreadable_detail(workflows, harness_repo: str = "", checkout: str | None = None) -> str:
    """The ERROR detail (fits the 300-character result line) when the repo calls harness workflows and
    no copy of them is readable: the fix first, then what could not be read and what failed."""
    checkout = os.environ.get(CHECKOUT_ENV, "") if checkout is None else checkout
    hx = harness_repo or "the harness repo"
    tried = {"failure": f" The checkout of {hx} failed (its token cannot read it).",
             "success": " The checkout held no workflows."}.get(checkout, "")
    return (f"Fix: pin a harness release whose image ships workflows/ (4.0.0+), or give the nightly a reader "
            f"token (BASELINE_TOKEN or ESTATE_READER_TOKEN) with Contents: read on {hx}.{tried} "
            f"Not readable: {', '.join(sorted(set(workflows)))}")


def add_args(command: str, parser) -> None:
    parser.add_argument("--repo-root", default="", help="the checkout to inventory [the working folder]")


def main(a) -> int:
    """`python -m harnesslib coverage [--out FILE]`: writes the HX-COVERAGE result (warn only;
    ERROR when the inventory cannot be made)."""
    from . import app as app_mod
    from . import paths, result
    results = Path(os.environ.get("HARNESS_RESULTS_DIR", "harness-out/results"))
    findings = Path(os.environ.get("HARNESS_FINDINGS_DIR") or results.parent / "findings")
    result.start(results, CHECK_ID)
    repo = Path(getattr(a, "repo_root", "") or paths.repo()).resolve()
    try:
        app = app_mod.load(repo)
    except PolicyError as exc:
        app = None             # no .NET solution here, or app.yml is broken (the gate reports that)
        print(f"{CHECK_ID}: app.yml not used: {exc}")
    try:
        rep = inventory(repo, paths.home(), app, harness_repo=paths.source(), central=paths.is_central())
    except (PolicyError, OSError, ValueError) as exc:
        result.finish(results, CHECK_ID, "ERROR", "inventory_failed", detail=str(exc)[:300])
        print(f"{CHECK_ID}: the inventory could not be made: {exc}")
        return 2
    gaps = rep.gaps
    incomplete = rep.coverage.incomplete if rep.coverage else []
    if getattr(a, "out", ""):
        out = {"version": 1, "check": CHECK_ID, "items": rep.items, "gaps": [g.to_dict() for g in gaps],
               "unresolved": rep.coverage.unresolved if rep.coverage else [], "incomplete": incomplete}
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(out, indent=1, sort_keys=True))
    result.write_findings(findings, CHECK_ID, [
        {"file": (g.paths or [""])[0] or None, "line": None, "rule": g.identity, "message": f"{g.identity}: {g.detail}"}
        for g in gaps])
    unresolved = rep.coverage.unresolved if rep.coverage else []
    note = f"; {len(unresolved)} settings could not be read: {'; '.join(unresolved)[:200]}" if unresolved else ""
    total = max(rep.items, len(gaps), 1)
    for g in gaps:
        print(f"{CHECK_ID}: {g.identity}: {g.detail}")
    unreadable = rep.coverage.harness_unreadable if rep.coverage else []
    if unreadable:
        # Skip is not pass: the gates this repo calls cannot be read, so nothing can be said about what
        # they cover. ERROR (never NOT_RUN or PASS), with the fix in the detail.
        detail = harness_unreadable_detail(unreadable, paths.source())
        result.finish(results, CHECK_ID, "ERROR", HARNESS_UNREADABLE, new_findings=len(gaps), detail=detail[:300])
        print(f"{CHECK_ID}: ERROR {HARNESS_UNREADABLE}: {detail}. Looked in: {'; '.join(HARNESS_WORKFLOWS_LOOKED)}")
        return 2
    if incomplete:
        result.finish(results, CHECK_ID, "ERROR", "inventory_incomplete", new_findings=len(gaps),
                      detail=f"called workflows that could not be read: {'; '.join(incomplete)}"[:300])
        print(f"{CHECK_ID}: the inventory is incomplete: {'; '.join(incomplete)}")
        return 2
    if gaps:
        result.finish(results, CHECK_ID, "FAIL", "coverage_gaps", passed=total - len(gaps) if total > len(gaps) else 0,
                      total=total, new_findings=len(gaps),
                      detail=f"{len(gaps)} gaps: " + ", ".join(g.identity for g in gaps)[:240] + note)
    else:
        result.finish(results, CHECK_ID, "PASS", "", passed=total, total=total,
                      detail=f"{rep.items} inventory items, all covered{note}")
    return 0
