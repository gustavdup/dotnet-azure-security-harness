"""Versions and updates: the inventory (harness/versions.yml), scanner image pins and HX-VERSIONS.

HX-VERSIONS (repo-nightly, rollout mode block-new):

- new findings (they turn the nightly red):
    an update job in .github/dependabot.yml with no successful run in `max_days_since_update_run`
    (default from the updates.yml schedule: daily 4 (weekdays only), weekly 8, monthly 32 days);
    a component whose pinned version has a GitHub advisory fixed in a newer release;
    inventory drift: a workflow uses an action, runner or image that versions.yml does not list,
    or updates.yml and dependabot.yml disagree (jobs, schedule, the three groups per job);
- backlog findings (they warn):
    a component more than `behind_warn_days` behind the oldest newer release;
    (4.0.0) the harness release of a product repo follows its updates.yml harness_channel: a stable
    repo never sees a beta; a beta repo is BEHIND on a newer beta and WARN while it stays on a beta
    after the final shipped; a beta pin on the stable channel is a FAIL (harness_pin_not_release);
    a product repo's caller (pr-gate, codeql, dependabot-auto-merge) whose triggers leave out the
    repo's default branch (`branches: [main]` on a repo whose default branch is not main);
    a Dependabot pull request, single or grouped, open longer than `pr_open_warn_days`
    (default from the schedule: daily 7, weekly 14, monthly 35 days);
    a reader token that expires within `token_warn_days`;
    an update job whose newest Dependabot security update run failed (EST-07 fails on the alerts);
- ERROR: a lookup failed (GitHub, PyPI, .NET metadata), a Dependabot run title could not be
  read, or a reader token secret GitHub rejects (with what to do). ERROR is never PASS. A component with no lookup source (`latest_from: none`) is shown as
  NOT_TRACKED with its reason and is left out of PASSED/TOTAL.

Every external call goes through an injected function, so the logic is tested offline.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import asdict, astuple, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import harness_version
from . import tokens as T
from . import updates as U
from .policy import PolicyError, load_yaml
from .scanners import Outcome

IMAGE_FROM = re.compile(r"^FROM\s+(?P<ref>(?P<image>[a-z0-9][a-z0-9._/-]*(?::\d+)?/?[a-z0-9._/-]*):(?P<tag>[A-Za-z0-9._-]+)"
                        r"@sha256:(?P<digest>[0-9a-f]{64}))\s*$")
_USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?(?P<ref>[^@\s'\"]+)@(?P<sha>[^\s'\"#]+)['\"]?\s*(?:#\s*(?P<comment>\S+))?", re.M)
_IMAGE_VAR = re.compile(r"\$\{?([A-Z][A-Z0-9_]*_IMAGE)\b")
_LITERAL_IMAGE = re.compile(r"(?:docker://|^\s*image:\s*)(\S+)", re.M)
_REQ = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<ver>[^\s;\\]+)", re.M)
_BICEP_API = re.compile(r"resource\s+\w+\s+'[^'@]+@(\d{4}-\d{2}-\d{2}(?:-preview)?)'")
_PRERELEASE = re.compile(r"(a|b|rc|dev|alpha|beta|pre|preview)\d*", re.I)


class LookupFailed(Exception):
    pass


# --------------------------------------------------------------------------- image pins


def image_pins(images_dir: Path) -> dict[str, str]:
    """{TOOL_IMAGE: image:tag@sha256:...} from harness/images/<tool>/Dockerfile.

    Each Dockerfile must be exactly one FROM line with a tag and a digest. Anything else is a
    configuration error: the gate never runs an image that is not pinned by digest."""
    out: dict[str, str] = {}
    files = sorted(Path(images_dir).glob("*/Dockerfile"))
    if not files:
        raise PolicyError(f"no scanner image Dockerfiles under {images_dir}")
    for f in files:
        lines = [ln.strip() for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        m = IMAGE_FROM.match(lines[0]) if len(lines) == 1 else None
        if not m:
            raise PolicyError(f"{f}: must be one line 'FROM image:tag@sha256:<64 hex>' (found {len(lines)} instruction lines)")
        out[f.parent.name.upper().replace("-", "_") + "_IMAGE"] = m.group("ref")
    return out


def parse_image(ref: str) -> dict:
    m = IMAGE_FROM.match("FROM " + ref)
    return m.groupdict() if m else {}


# Scanner images come from a copy of each pinned image in the harness repo's own package space on
# ghcr.io (.github/workflows/mirror-scanners.yml copies them with the same digest), because
# anonymous Docker Hub pulls on shared runners hit its rate limit and the gate then fails closed
# on every pull request. The pull falls back to the Docker Hub reference with the same digest,
# never to a tag. Images from mcr.microsoft.com have no such limit and are not mirrored.
UNMIRRORED_REGISTRIES = ("mcr.microsoft.com/",)
_SOURCE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+$")
_TOOL = re.compile(r"^[a-z0-9][a-z0-9._-]*$")

# The scanner images each job of the reusable workflows runs (github.job of the called workflow).
# setup-job.sh pulls only these, so a job never pulls an image it does not run. A job that is not
# listed pulls every mirrored image. test_scanner_mirror.py checks this against the workflows.
JOB_IMAGES: dict[str, tuple[str, ...]] = {
    "secrets": ("gitleaks",), "history": ("gitleaks",), "semgrep": ("semgrep",), "iac": ("checkov",),
    # FIX11-6: the Docker tests of the self-test run the pinned Gitleaks (from the mirror, never Docker Hub).
    "selftest": ("actionlint", "gitleaks"),
    # The added test files run here, Docker-marked ones included (a skipped added test fails HX-SELFTEST).
    "selftest-added": ("gitleaks",),
    # Jobs that run setup-job.sh and no scanner image.
    "build-test": (), "security-tests": (), "policy": (), "dependency-review": (), "verdict": (),
    "comment": (), "notify": (), "dotnet": (), "repo": (), "report": (), "watch": (), "config": (),
    "merge": (), "estate": (), "rescan": (), "finding-issues": (), "collect-prs": (), "collect-runs": (), "collect-send": (),
    # 4.0.0 (F0): pr-gate js-audit (PR-01-JS) and startup-smoke (PR-10; repo-nightly EST-10 too), and the
    # jobs of self-improve.yml (naming-400 section 2). None runs a scanner image.
    "js-audit": (), "startup-smoke": (),
    "si-switch": (), "si-detect": (), "si-triage": (), "si-publish": (), "si-decide": (),
    "si-push": (), "si-assign": (), "si-approve-runs": (), "si-judge": (),
    # 4.0.0-beta.5 (PR F): the AI jobs run the AI command line in the agent container behind the egress proxy.
    "si-roles": ("agent-base", "egress-proxy"), "si-code": ("agent-base", "egress-proxy"),
    "si-review": ("agent-base", "egress-proxy"),
    "si-outcome": (), "si-rollback": (), "si-ignore": (), "si-report": (), "si-health": (), "si-send": (),
    # 4.0.0-beta.4: the missed-secret detector's input runs the gate's Gitleaks command over the alerts' commits.
    "si-secret-alerts": ("gitleaks",),
    # 4.0.0-beta.7 (the beta group): beta.yml's job runs each beta check in one of these (harnesslib.betarun
    # IMAGES): Semgrep rules, Checkov checks, and module checks in the pinned Python image.
    "beta": ("semgrep", "checkov", "egress-proxy"),
}


def mirror_base(source: str) -> str:
    """ghcr.io/<owner>/<repo>/scanners for the harness repo owner/repo ('' when unknown)."""
    source = (source or "").strip()
    if not source:
        return ""
    if not _SOURCE.match(source):
        raise PolicyError(f"harness source {source!r} is not owner/repo")
    return f"ghcr.io/{source.lower()}/scanners"


def mirror_ref(tool: str, pin: str, base: str) -> str | None:
    """The mirror reference for a pin: <base>/<tool>:<tag>@sha256:<same digest>.

    None for a registry that is not mirrored (mcr.microsoft.com). A pin without a digest is refused."""
    m = IMAGE_FROM.match("FROM " + (pin or ""))
    if not m:
        raise PolicyError(f"{tool}: {pin!r} is not image:tag@sha256:<64 hex>; the harness only pulls by digest")
    if not _TOOL.match(tool or ""):
        raise PolicyError(f"{tool!r} is not a harness/images/<tool> folder name")
    if m.group("image").startswith(UNMIRRORED_REGISTRIES):
        return None
    if not base:
        raise PolicyError("no mirror base (the harness repo is not known)")
    return f"{base}/{tool}:{m.group('tag')}@sha256:{m.group('digest')}"


def fallback_ref(mirror: str, hub: str) -> str:
    """The Docker Hub reference to fall back to: only one with exactly the mirror's digest."""
    dm, dh = (mirror or "").rpartition("@")[2], (hub or "").rpartition("@")[2]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", dh) or dm != dh or not IMAGE_FROM.match("FROM " + hub):
        raise PolicyError(f"fallback {hub!r} does not have the mirror's digest {dm!r}; no fallback")
    return hub


# The declared extension point for a new job (review of #325): harness/config/job-images.yml, one
# entry per job JOB_IMAGES does not list (`jobs: {<job>: [<tool>, ...]}`), each tool a folder of
# harness/images. An agent's new-gate task adds a job there; it never changes this file.
JOB_IMAGES_FILE = "config/job-images.yml"
_JOB = re.compile(r"^[a-z][a-z0-9-]{0,62}$")


def job_images(home: Path | None = None) -> dict[str, tuple[str, ...]]:
    """JOB_IMAGES with the entries of harness/config/job-images.yml (home: the harness folder). A job
    JOB_IMAGES already lists, an unknown key, a job or tool name of another shape, or a tool with no
    image folder is a PolicyError: the file only adds."""
    from .weaken import strict_load
    home = Path(home) if home is not None else Path(__file__).resolve().parents[2]
    f = home / JOB_IMAGES_FILE
    out = dict(JOB_IMAGES)
    if not f.is_file():
        return out
    try:
        doc = strict_load(f.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001 - any YAML error: the file is not usable
        raise PolicyError(f"{JOB_IMAGES_FILE}: not valid YAML ({type(exc).__name__})") from None
    if not isinstance(doc, dict) or set(doc) - {"version", "jobs"} or doc.get("version") != 1:
        raise PolicyError(f"{JOB_IMAGES_FILE}: only `version: 1` and `jobs:` may be set")
    jobs = doc.get("jobs") or {}
    if not isinstance(jobs, dict):
        raise PolicyError(f"{JOB_IMAGES_FILE}: jobs is not a mapping")
    for job, tools in jobs.items():
        if not isinstance(job, str) or not _JOB.match(job):
            raise PolicyError(f"{JOB_IMAGES_FILE}: {str(job)[:40]!r} is not a job id")
        if job in JOB_IMAGES:
            raise PolicyError(f"{JOB_IMAGES_FILE}: {job} is already in versions.JOB_IMAGES (the file only adds jobs)")
        if not isinstance(tools, list) or not all(isinstance(t, str) and _TOOL.match(t) for t in tools):
            raise PolicyError(f"{JOB_IMAGES_FILE}: {job}: a list of image names")
        missing = [t for t in tools if not (home / "images" / t / "Dockerfile").is_file()]
        if missing:
            raise PolicyError(f"{JOB_IMAGES_FILE}: {job}: no image {', '.join(missing)} in harness/images")
        out[job] = tuple(tools)
    return out


# Images a job pulls in the harness repo only, on top of JOB_IMAGES (the step that runs them is
# `if: env.HARNESS_CENTRAL == '1'`): full-scan repo runs HX-SHELLCHECK with the actionlint image.
CENTRAL_JOB_IMAGES: dict[str, tuple[str, ...]] = {"repo": ("actionlint",)}


def image_sources(images_dir: Path, base: str, job: str | None, central: bool = False) -> list[tuple[str, str, str]]:
    """[(NAME_IMAGE, docker hub ref, mirror ref)] for the mirrored images a job runs (job None: all).
    central: the harness repo, where CENTRAL_JOB_IMAGES are pulled too."""
    pins = image_pins(images_dir)
    listed = job_images(Path(images_dir).parent)
    tools = None if job is None or job not in listed else set(listed[job])
    if tools is not None and central:
        tools |= set(CENTRAL_JOB_IMAGES.get(job, ()))
    out = []
    for f in sorted(Path(images_dir).glob("*/Dockerfile")):
        tool = f.parent.name
        var = tool.upper().replace("-", "_") + "_IMAGE"
        if tools is not None and tool not in tools:
            continue
        mirror = mirror_ref(tool, pins[var], base)
        if mirror is None:
            continue
        out.append((var, fallback_ref(mirror, pins[var]), mirror))
    return out


# --------------------------------------------------------------------------- inventory


@dataclass
class Component:
    id: str
    name: str
    type: str
    updated_by: str
    pinned_in: str = ""
    pinned: str = ""
    latest_from: object = "none"
    advisories: dict = field(default_factory=dict)
    reason: str = ""


def load_inventory(path: Path) -> list[Component]:
    data = load_yaml(path)
    comps, seen = [], set()
    for c in data.get("components") or []:
        if not isinstance(c, dict) or not c.get("id") or not c.get("type") or not c.get("updated_by"):
            raise PolicyError(f"{path}: every component needs id, type and updated_by ({c!r:.80})")
        if c["id"] in seen:
            raise PolicyError(f"{path}: duplicate component id {c['id']}")
        seen.add(c["id"])
        if not c.get("pinned_in") and not c.get("pinned"):
            raise PolicyError(f"{path}: {c['id']} needs pinned_in or pinned")
        if (c.get("latest_from") in (None, "none") or c.get("updated_by") == "manual") and not c.get("reason"):
            raise PolicyError(f"{path}: {c['id']} is not looked up or is updated by hand, so it needs a reason")
        comps.append(Component(id=str(c["id"]), name=str(c.get("name") or c["id"]), type=str(c["type"]),
                               updated_by=str(c["updated_by"]), pinned_in=str(c.get("pinned_in") or ""),
                               pinned=str(c.get("pinned") or ""), latest_from=c.get("latest_from", "none") or "none",
                               advisories=c.get("advisories") or {}, reason=str(c.get("reason") or "")))
    return comps


def _workflow_files(repo: Path) -> list[Path]:
    gh = Path(repo) / ".github"
    return sorted([*gh.glob("workflows/*.yml"), *gh.glob("workflows/*.yaml"), *gh.glob("actions/*/action.yml"),
                   *gh.glob("actions/*/action.yaml")])


@dataclass
class Usage:
    actions: dict[str, set] = field(default_factory=dict)      # owner/repo -> {version comments}
    action_files: dict[str, str] = field(default_factory=dict)  # owner/repo -> first file using it
    runners: dict[str, str] = field(default_factory=dict)      # label -> first file
    image_vars: dict[str, str] = field(default_factory=dict)   # GITLEAKS_IMAGE -> first file
    literal_images: dict[str, str] = field(default_factory=dict)
    images_defined_in_workflows: dict[str, str] = field(default_factory=dict)


# The runs-on expression of the AI jobs (si-switch validates HARNESS_AGENT_RUNNER) and the runner ids it can
# give for the inventory. The harness-agent-* labels of the 4.1 self-hosted runners are not listed yet.
AGENT_RUNNER_EXPR = "${{ needs.si-switch.outputs.agent_runner }}"
AGENT_RUNNER_IDS = ("ubuntu-latest", "ubuntu-26.04")


def _runs_on(job: dict) -> list[str]:
    r = job.get("runs-on")
    if isinstance(r, str) and r.strip() == AGENT_RUNNER_EXPR:
        return list(AGENT_RUNNER_IDS)
    if isinstance(r, str):
        return [r]
    if isinstance(r, list):
        return [str(x) for x in r]
    if isinstance(r, dict) and r.get("labels"):
        lab = r["labels"]
        return [lab] if isinstance(lab, str) else [str(x) for x in lab]
    return []


def scan_usage(repo: Path) -> Usage:
    u = Usage()
    for f in _workflow_files(repo):
        rel = f.relative_to(repo).as_posix()
        text = f.read_text(encoding="utf-8", errors="replace")
        for m in _USES.finditer(text):
            ref = m.group("ref")
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            key = "/".join(ref.split("/")[:2]).lower()
            u.actions.setdefault(key, set()).add((m.group("comment") or "").strip())
            u.action_files.setdefault(key, rel)
        for m in _IMAGE_VAR.finditer(text):
            u.image_vars.setdefault(m.group(1), rel)
        for m in _LITERAL_IMAGE.finditer(text):
            u.literal_images.setdefault(m.group(1).strip("'\""), rel)
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        for scope in [doc] + [j for j in (doc.get("jobs") or {}).values() if isinstance(j, dict)]:
            for k, v in (scope.get("env") or {}).items() if isinstance(scope.get("env"), dict) else []:
                if str(k).endswith("_IMAGE") and k != "HARNESS_IMAGE" and "@sha256:" in str(v):
                    u.images_defined_in_workflows.setdefault(str(k), rel)
        for job in (doc.get("jobs") or {}).values():
            if isinstance(job, dict):
                for label in _runs_on(job):
                    u.runners.setdefault(label, rel)
    return u


def coverage(repo: Path, comps: list[Component]) -> list[str]:
    """Problems: anything a workflow runs that the inventory does not list (and the reverse for images)."""
    u = scan_usage(repo)
    ids = {c.id.lower() for c in comps}
    problems = []
    for action, f in sorted(u.action_files.items()):
        if action not in ids:
            problems.append(f"{f}: action {action} is not listed in harness/versions.yml")
    for label, f in sorted(u.runners.items()):
        if label.lower() not in ids:
            problems.append(f"{f}: runner {label} is not listed in harness/versions.yml")
    image_dirs = {p.parent.name for p in (Path(repo) / "harness" / "images").glob("*/Dockerfile")}
    listed_images = {c.pinned_in for c in comps if c.type == "scanner-image"}
    for d in sorted(image_dirs):
        if f"harness/images/{d}/Dockerfile" not in listed_images:
            problems.append(f"harness/images/{d}/Dockerfile is not listed in harness/versions.yml")
    for p in sorted(listed_images):
        if not (Path(repo) / p).is_file():
            problems.append(f"harness/versions.yml lists {p}, which does not exist")
    # HARNESS_IMAGE is the harness itself (pinned by digest at release), not a scanner image.
    known_vars = {d.upper().replace("-", "_") + "_IMAGE" for d in image_dirs} | {"HARNESS_IMAGE"}
    for var, f in sorted(u.image_vars.items()):
        if var not in known_vars:
            problems.append(f"{f}: ${var} has no harness/images/<tool>/Dockerfile (scanner images are pinned there)")
    for var, f in sorted(u.images_defined_in_workflows.items()):
        problems.append(f"{f}: {var} is pinned in the workflow; pin it in harness/images/<tool>/Dockerfile instead")
    for img, f in sorted(u.literal_images.items()):
        problems.append(f"{f}: image {img} is used directly; pin it in harness/images/<tool>/Dockerfile and list it")
    return problems


# --------------------------------------------------------------------------- pins


def vtuple(v: str) -> tuple | None:
    """A comparable tuple from a version string, or None. 'v8.30.1' -> (8, 30, 1). Pre-releases -> None."""
    s = str(v or "").strip().lstrip("vV")
    m = re.match(r"^(\d+(?:\.\d+)*)", s)
    if not m:
        return None
    rest = s[m.end():]
    if rest and _PRERELEASE.match(rest.lstrip(".-")):
        return None  # a pre-release is never "the latest release"
    return tuple(int(x) for x in m.group(1).split("."))


def _pad(t: tuple, width: int = 6) -> tuple:
    return tuple(list(t) + [0] * max(0, width - len(t)))


def newer(a: tuple, b: tuple) -> bool:
    """a > b, padding with zeros (v7 == 7.0.0)."""
    n = max(len(a), len(b))
    return tuple(list(a) + [0] * (n - len(a))) > tuple(list(b) + [0] * (n - len(b)))


# --------------------------------------------------------------------------- harness releases (4.0.0)
# A harness release is X.Y.Z (stable) or X.Y.Z-beta.N (beta, N >= 1; a GitHub pre-release). Order:
# X.Y.Z-beta.1 < X.Y.Z-beta.2 < X.Y.Z < X.Y.(Z+1)-beta.1. A product repo follows one channel
# (.harness/updates.yml harness_channel): stable takes only X.Y.Z, beta takes both.

CHANNELS = ("stable", "beta")
HARNESS_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-beta\.([1-9][0-9]*))?$")


@dataclass(frozen=True, order=True)
class HarnessVersion:
    """A parsed harness release. Compares in release order (a beta sorts before its final)."""
    major: int
    minor: int
    patch: int
    final: int        # 1 for X.Y.Z, 0 for a beta of it
    beta: int         # N of -beta.N; 0 for a final

    @property
    def is_beta(self) -> bool:
        return not self.final

    @property
    def base(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    def __str__(self) -> str:
        return self.base + (f"-beta.{self.beta}" if self.is_beta else "")


def parse_harness_version(v: str) -> HarnessVersion | None:
    """'4.0.0', 'v4.0.0-beta.2' -> HarnessVersion; anything else (rc, beta without a number, a
    leading zero, four parts) -> None."""
    m = HARNESS_VERSION.match(str(v or "").strip().removeprefix("v"))
    if not m:
        return None
    beta = int(m.group(4) or 0)
    return HarnessVersion(int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if beta else 1, beta)


def is_beta(v: str) -> bool:
    p = parse_harness_version(v)
    return bool(p and p.is_beta)


def channel_allows(channel: str, v: str) -> bool:
    """A stable repo takes only final releases; a beta repo takes both."""
    p = parse_harness_version(v)
    return bool(p) and (channel == "beta" or not p.is_beta)


# The documented channel command (DOCS-2): run from harness/lib of a harness clone or image; -P keeps the
# current folder off the import path, so PYTHONPATH=. is what finds harnesslib. Messages, the updates.yml
# comment and the docs show this one string (append the channel).
CHANNEL_SET_COMMAND = ("cd harness/lib && PYTHONPATH=. python3.12 -P -m harnesslib.channel set "
                       "--repo-dir /path/to/APP --channel")


def pin_channel_problem(version: str, channel: str) -> str:
    """'' when a caller may pin the harness release `version` on this channel, else why not."""
    p = parse_harness_version(version)
    if p is None:
        return f"'{version}' is not a harness release version (X.Y.Z or X.Y.Z-beta.N)"
    if p.is_beta and channel != "beta":
        return (f"v{p} is a beta (pre-release) but .harness/updates.yml harness_channel is {channel}: pin the newest "
                f"stable release, or opt in with harness_channel: beta ({CHANNEL_SET_COMMAND} beta)")
    return ""


def harness_release_state(pinned: str, releases: list[tuple[str, bool]], channel: str) -> tuple[str, str, str]:
    """(state, latest on this channel, note) for the harness pin of a product repo.
    releases: (tag or version, is GitHub pre-release) for every published release.
    - stable: betas are invisible (a stable repo is never behind because a beta exists);
    - beta: the newest beta or final counts; a beta pin whose final (same X.Y.Z) or any newer final
      exists is WARN "move to the final release" (a beta repo must not stay on a beta after it shipped).
    state is PASS, BEHIND or WARN; ERROR when the pin cannot be read."""
    p = parse_harness_version(pinned)
    if p is None:
        return "ERROR", "", f"pinned version {pinned!r} is not X.Y.Z or X.Y.Z-beta.N"
    seen = []
    for tag, prerelease in releases:
        r = parse_harness_version(tag)
        if r is None or (prerelease and not r.is_beta) or (r.is_beta and not prerelease):
            continue  # a beta must be a GitHub pre-release and a final must not: anything else is not a release here
        if channel_allows(channel, str(r)):
            seen.append(r)
    if not seen:
        return "ERROR", "", f"no {channel} harness release could be read"
    latest = max(seen)
    if p.is_beta:
        finals = [r for r in seen if not r.is_beta and r > p]
        if finals:
            f = min(finals)
            return "WARN", str(latest), (f"on beta v{p}, but the final release v{f} has shipped: move to v{max(finals)} "
                                         f"(Dependabot proposes it; or {CHANNEL_SET_COMMAND} {channel})")
        if p.is_beta and channel != "beta":
            return "WARN", str(latest), f"on beta v{p} with harness_channel {channel}: {pin_channel_problem(str(p), channel)}"
    if latest > p:
        return "BEHIND", str(latest), f"v{latest} is out ({channel} channel)"
    return "PASS", str(latest), ""


@dataclass
class Pin:
    key: str              # component id, or <component id>:<package>
    name: str
    pinned: str           # as shown
    version: str = ""     # comparable version ('' when none)
    package: str = ""     # package name for PyPI and advisories
    file: str = ""
    problem: str = ""


def resolve_pins(repo: Path, c: Component, usage: Usage) -> list[Pin]:
    repo = Path(repo)
    if c.pinned and not c.pinned_in:
        return [Pin(c.id, c.name, c.pinned, version=c.pinned if vtuple(c.pinned) else "")]
    src = c.pinned_in
    if src == "workflows":
        vers = sorted(v for v in usage.actions.get(c.id.lower(), set()) if v)
        f = usage.action_files.get(c.id.lower(), "")
        if c.id.lower() not in usage.actions:
            return [Pin(c.id, c.name, "not used", file=f, problem="listed but no workflow uses it")]
        if not vers or "" in usage.actions.get(c.id.lower(), set()):
            return [Pin(c.id, c.name, "no version comment", file=f,
                        problem="pinned by SHA without a '# vX.Y.Z' comment; the version cannot be compared")]
        if c.type == "harness":   # 4.0.0: a harness pin may be a beta (X.Y.Z-beta.N)
            good = [v for v in vers if parse_harness_version(v)]
            low = min(good, key=parse_harness_version) if good else vers[0]
        else:
            good = [v for v in vers if vtuple(v)]
            low = min(good, key=lambda v: _pad(vtuple(v))) if good else vers[0]
        shown = low if len(vers) == 1 else f"{low} (also {', '.join(v for v in vers if v != low)})"
        return [Pin(c.id, c.name, shown, version=low, package=c.id, file=f)]
    if src == "app:global_json":   # the app's SDK pin, wherever <settings>/app.yml puts it
        from . import app as appcfg
        src = appcfg.load(repo).global_json
    p = repo / src
    if src.endswith("Dockerfile"):
        try:
            ref = next(iter(image_pins_file(p).values()))
        except (OSError, PolicyError, StopIteration) as exc:
            return [Pin(c.id, c.name, "unreadable", file=src, problem=str(exc)[:200])]
        img = parse_image(ref)
        return [Pin(c.id, c.name, f"{img['tag']} ({img['digest'][:12]})", version=img["tag"], package=c.advisories.get("package", ""), file=src)]
    if src.endswith(".txt"):
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            return [Pin(c.id, c.name, "unreadable", file=src, problem=str(exc)[:200])]
        pins = [Pin(f"{c.id}:{m.group('name').lower()}", f"{m.group('name').lower()} ({c.name.split(' (')[0]})", m.group("ver"),
                    version=m.group("ver"), package=m.group("name").lower(), file=src) for m in _REQ.finditer(text)]
        return pins or [Pin(c.id, c.name, "no pins", file=src, problem="no name==version lines")]
    if src.endswith("global.json"):
        try:
            from .dotnet_currency import parse_global_json
            v = str(parse_global_json(p.read_text(encoding="utf-8-sig"))["sdk"]["version"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return [Pin(c.id, c.name, "unreadable", file=src, problem=f"global.json has no sdk.version: {exc}"[:200])]
        return [Pin(c.id, c.name, v, version=v, file=src)]
    if src == "bicep-files":
        found = sorted({m.group(1) for f in repo.rglob("*.bicep") if ".git" not in f.parts
                        for m in _BICEP_API.finditer(f.read_text(encoding="utf-8", errors="replace"))})
        return [Pin(c.id, c.name, f"{found[0]} to {found[-1]} ({len(found)} versions)" if found else "none found")]
    return [Pin(c.id, c.name, "unknown source", problem=f"pinned_in {src!r} is not a known source")]


def image_pins_file(p: Path) -> dict[str, str]:
    lines = [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    m = IMAGE_FROM.match(lines[0]) if len(lines) == 1 else None
    if not m:
        raise PolicyError(f"{p.name}: not one 'FROM image:tag@sha256:...' line")
    return {p.parent.name: m.group("ref")}


# --------------------------------------------------------------------------- lookups


@dataclass
class Release:
    version: str
    vt: tuple
    published: datetime | None
    security: bool = False


def _ts(s) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def github_releases(gh_get, repo: str, tag_prefix: str | None = None) -> list[Release]:
    code, body = gh_get(f"/repos/{repo}/releases?per_page=100")
    if code != 200 or not isinstance(body, list):
        raise LookupFailed(f"GitHub releases for {repo}: HTTP {code}")
    out = []
    for r in body:
        if r.get("draft") or r.get("prerelease"):
            continue
        tag = str(r.get("tag_name") or "")
        if tag_prefix:
            if not tag.startswith(tag_prefix):
                continue
            tag = tag[len(tag_prefix):]
        vt = vtuple(tag)
        if vt:
            out.append(Release(tag, vt, _ts(r.get("published_at") or r.get("created_at"))))
    if not out:
        raise LookupFailed(f"GitHub releases for {repo}: no release tag could be read")
    return out


def harness_releases(gh_get, repo: str) -> list[tuple[Release, bool]]:
    """Every published harness release, betas included: (Release with vt = the HarnessVersion
    tuple, is a GitHub pre-release). A beta tag that is not marked pre-release, or a final that is,
    is left out (release.yml marks every beta, and only betas)."""
    code, body = gh_get(f"/repos/{repo}/releases?per_page=100")
    if code != 200 or not isinstance(body, list):
        raise LookupFailed(f"GitHub releases for {repo}: HTTP {code}")
    out = []
    for r in body:
        if not isinstance(r, dict) or r.get("draft"):
            continue
        hv = parse_harness_version(str(r.get("tag_name") or ""))
        pre = bool(r.get("prerelease"))
        if hv is None or pre != hv.is_beta:
            continue
        out.append((Release(str(hv), astuple(hv), _ts(r.get("published_at") or r.get("created_at"))), pre))
    if not out:
        raise LookupFailed(f"GitHub releases for {repo}: no release tag could be read")
    return out


def pypi_releases(http_json, package: str) -> list[Release]:
    try:
        data = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json")
        rels = data["releases"]
    except Exception as exc:  # network or format: ERROR for this package
        raise LookupFailed(f"PyPI {package}: {type(exc).__name__}: {exc}"[:200]) from exc
    out = []
    for ver, files in (rels or {}).items():
        vt = vtuple(ver)
        files = [f for f in files or [] if not f.get("yanked")]
        if vt and files:
            out.append(Release(ver, vt, min((_ts(f.get("upload_time_iso_8601") or f.get("upload_time")) for f in files),
                                            key=lambda d: d or datetime.max.replace(tzinfo=timezone.utc))))
    if not out:
        raise LookupFailed(f"PyPI {package}: no releases")
    return out


def dotnet_releases(http_json, pinned: str) -> list[Release]:
    from . import dotnet_currency as D
    try:
        t = vtuple(pinned)
        index = D.fetch_json(http_json, D.INDEX_URL)
        row = next((c for c in index["releases-index"] if c.get("channel-version") == f"{t[0]}.{t[1]}"), None)
        if row is None:
            raise LookupFailed(f".NET channel {t[0]}.{t[1]} is not in the release index")
        rel = D.fetch_json(http_json, row["releases.json"])
    except LookupFailed:
        raise
    except Exception as exc:
        raise LookupFailed(f".NET release metadata: {type(exc).__name__}: {exc}"[:200]) from exc
    out = []
    for r in rel.get("releases") or []:
        sdks = [s.get("version") for s in r.get("sdks") or []] or [(r.get("sdk") or {}).get("version")]
        for s in sdks:
            vt = vtuple(s or "")
            if vt:
                out.append(Release(s, vt, _ts(str(r.get("release-date", "")) + "T00:00:00+00:00"), bool(r.get("security"))))
    if not out:
        raise LookupFailed(".NET release metadata: no SDK releases")
    return out


def advisories_for(gh_get, ecosystem: str, package: str, version: str) -> list[dict]:
    """GitHub-reviewed advisories that affect package@version. Raises LookupFailed."""
    q = urllib.parse.quote(f"{package}@{version}", safe="@/")
    code, body = gh_get(f"/advisories?ecosystem={urllib.parse.quote(ecosystem)}&affects={q}&per_page=100")
    if code != 200 or not isinstance(body, list):
        raise LookupFailed(f"advisories for {package}@{version}: HTTP {code}")
    out = []
    for a in body:
        if a.get("withdrawn_at"):
            continue
        for v in a.get("vulnerabilities") or []:
            name = str(((v.get("package") or {}).get("name")) or "")
            if name.lower().replace("_", "-") == package.lower().replace("_", "-"):
                out.append({"ghsa": a.get("ghsa_id"), "severity": a.get("severity"), "patched": v.get("first_patched_version") or ""})
    return out


# --------------------------------------------------------------------------- Dependabot runs and PRs

_TITLE = re.compile(r"^(?P<eco>[a-z][a-z_-]*) in (?P<dirs>.+?)(?: for .+)? - Update #\d+$")


def parse_run_title(title: str) -> tuple[str, list[str]] | None:
    """'github_actions in /., /.github/actions/* - Update #1' -> ('github-actions', ['/', '/.github/actions/*'])."""
    m = _TITLE.match(str(title or "").strip())
    if not m:
        return None
    return U.norm_ecosystem(m.group("eco")), [U.norm_dir(d) for d in m.group("dirs").split(", ") if d.strip()]


_SECURITY_DEPS = re.compile(r" for (?P<deps>.+?) - Update #\d+$")


def security_run_deps(title: str) -> list[str] | None:
    """A security update run is titled '<eco> in <dirs> for <dep>, <dep> - Update #N' (version update
    runs have no ' for ...'). The dependency names, or None for a version update run."""
    m = _SECURITY_DEPS.search(str(title or "").strip())
    if not m:
        return None
    return [d.strip() for d in m.group("deps").split(",") if d.strip()]


def dependabot_runs(gh_get, repo: str, since: datetime, max_pages: int = 5) -> list[dict]:
    runs = []
    for page in range(1, max_pages + 1):
        code, body = gh_get(f"/repos/{repo}/actions/runs?event=dynamic&created=%3E%3D{since:%Y-%m-%d}&per_page=100&page={page}")
        if code != 200 or not isinstance(body, dict):
            raise LookupFailed(f"Dependabot runs: HTTP {code}")
        batch = body.get("workflow_runs") or []
        runs += [r for r in batch if str(r.get("path", "")).startswith("dynamic/dependabot/dependabot-updates")
                 or r.get("name") == "Dependabot Updates"]
        if len(batch) < 100:
            break
    return runs


def dependabot_prs(gh_get, repo: str) -> list[dict]:
    code, body = gh_get(f"/repos/{repo}/pulls?state=open&per_page=100")
    if code != 200 or not isinstance(body, list):
        raise LookupFailed(f"open pull requests: HTTP {code}")
    return [p for p in body if ((p.get("user") or {}).get("login")) == U.DEPENDABOT_LOGIN]


_GROUP_BRANCH = re.compile(r"^(?P<group>.+-(?:" + "|".join(U.GROUP_KINDS) + r"))-[0-9a-f]{6,}$")


def pr_group(pr: dict) -> str:
    """The dependency group of a grouped Dependabot pull request, from its branch
    (dependabot/<ecosystem>/<directory...>/<group>-<digest>); '' for a single-package one."""
    last = str(((pr.get("head") or {}).get("ref")) or "").rsplit("/", 1)[-1]
    m = _GROUP_BRANCH.match(last)
    return m.group("group") if m else ""


def dependabot_closed_prs(gh_get, repo: str) -> list[dict]:
    """The most recently updated closed Dependabot pull requests (one page): the earlier pull
    requests of a group that Dependabot replaced."""
    code, body = gh_get(f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100")
    if code != 200 or not isinstance(body, list):
        raise LookupFailed(f"closed pull requests: HTTP {code}")
    return [p for p in body if ((p.get("user") or {}).get("login")) == U.DEPENDABOT_LOGIN]


REPLACED_WITHIN = timedelta(hours=2)


def waiting_since(pr: dict, closed: list[dict]) -> datetime | None:
    """When the update this pull request carries first waited for a person. A group pull request is
    closed and opened again (new branch digest) whenever its set of updates changes, so its own age
    restarts every run. Follow the chain back: an unmerged closed pull request of the same group
    (same branch apart from the digest) closed within two hours of this one opening is its
    predecessor."""
    start = _ts(pr.get("created_at"))
    group = pr_group(pr)
    if not group or start is None:
        return start
    stem = str(((pr.get("head") or {}).get("ref")) or "").rsplit("-", 1)[0]
    prior = [c for c in closed if not c.get("merged_at") and pr_group(c) == group
             and str(((c.get("head") or {}).get("ref")) or "").rsplit("-", 1)[0] == stem]
    used = {pr.get("number")}
    while True:
        prev = [c for c in prior if c.get("number") not in used and _ts(c.get("closed_at"))
                and abs(_ts(c.get("closed_at")) - start) <= REPLACED_WITHIN and _ts(c.get("created_at"))
                and _ts(c.get("created_at")) < start]
        if not prev:
            return start
        c = min(prev, key=lambda x: _ts(x.get("created_at")))
        used.add(c.get("number"))
        start = _ts(c.get("created_at"))


def pr_job(pr: dict, jobs: list[U.UpdateJob]) -> U.UpdateJob | None:
    """The update job a Dependabot pull request belongs to. A grouped one names its job in the group
    (<job>-security, <job>-minor-patch, <job>-major). Otherwise, from the branch
    dependabot/<ecosystem>/<directory...>/<dependency>: the job whose directory is the longest prefix."""
    parts = str(((pr.get("head") or {}).get("ref")) or "").split("/")
    if len(parts) < 3 or parts[0] != "dependabot":
        return None
    eco = U.norm_ecosystem(parts[1])
    group = pr_group(pr)
    if group:
        for j in jobs:
            if j.ecosystem == eco and group == f"{j.id}-{U.group_kind(group)}":
                return j
    rest = "/" + "/".join(parts[2:])
    same = [j for j in jobs if j.ecosystem == eco]
    best, best_len = None, -1
    for j in same:
        for d in j.directories:
            base = d.split("*")[0].rstrip("/")
            if rest.startswith(base + "/") or base == "":
                if len(base) > best_len:
                    best, best_len = j, len(base)
    return best or (same[0] if len(same) == 1 else None)


# --------------------------------------------------------------------------- tokens


def parse_expiry(value: str) -> datetime | None:
    v = str(value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S %z"):
        try:
            d = datetime.strptime(v, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    d = _ts(v)
    if d and not d.tzinfo:
        d = d.replace(tzinfo=timezone.utc)
    return d


def token_rows(probe, tokens: dict[str, str], now: datetime, warn_days: int) -> list[dict]:
    """probe(token) -> (http status, headers dict with lower-case keys). One row per token that is set."""
    rows = []
    for name, tok in tokens.items():
        tok = T.clean(tok)
        if not tok:
            continue
        try:
            code, headers = probe(tok)
        except Exception:  # never the exception text: it can hold the header, so the token
            rows.append({"name": name, "state": "ERROR", "expires": "", "days_left": None,
                         "note": T.unusable_message(name)})
            continue
        if code == 401:
            rows.append({"name": name, "state": "ERROR", "expires": "", "days_left": None,
                         "note": T.rejected_message(name)})
            continue
        if code != 200:
            rows.append({"name": name, "state": "ERROR", "expires": "", "days_left": None, "note": f"HTTP {code}"})
            continue
        raw = (headers or {}).get("github-authentication-token-expiration", "")
        if not raw:
            rows.append({"name": name, "state": "NOT_TRACKED", "expires": "", "days_left": None,
                         "note": "no expiry date reported (a GitHub App token or a token without expiry)"})
            continue
        exp = parse_expiry(raw)
        if exp is None:
            rows.append({"name": name, "state": "ERROR", "expires": raw, "days_left": None, "note": "expiry header unreadable"})
            continue
        days = (exp - now).total_seconds() / 86400
        rows.append({"name": name, "state": "WARN" if days <= warn_days else "PASS", "expires": exp.strftime("%Y-%m-%d"),
                     "days_left": int(days), "note": f"expires in {int(days)} days; rotate it" if days <= warn_days else ""})
    return rows


# --------------------------------------------------------------------------- the check


@dataclass
class Lookups:
    gh_get: object
    http_json: object
    token_probe: object = None


@dataclass
class Report:
    harness_version: str
    generated_at: str
    components: list[dict] = field(default_factory=list)
    jobs: list[dict] = field(default_factory=list)
    tokens: list[dict] = field(default_factory=list)
    callers: list[dict] = field(default_factory=list)      # product repo: callers that miss the default branch (WARN)
    inventory: list[str] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=1, sort_keys=True, default=str)


def _releases(c: Component, pin: Pin, lk: Lookups) -> list[Release]:
    lf = c.latest_from
    if isinstance(lf, dict) and lf.get("github_release"):
        return github_releases(lk.gh_get, lf["github_release"], lf.get("tag_prefix"))
    if lf == "pypi":
        return pypi_releases(lk.http_json, pin.package)
    if lf == "dotnet":
        return dotnet_releases(lk.http_json, pin.version)
    raise LookupFailed(f"latest_from {lf!r} is not a known source")


def release_url(c: Component, pin: Pin) -> str:
    """Where the component's releases are listed, from its lookup source; empty when it has none."""
    lf = c.latest_from
    if isinstance(lf, dict) and lf.get("github_release"):
        return f"https://github.com/{lf['github_release']}/releases"
    if lf == "pypi" and pin.package:
        return f"https://pypi.org/project/{pin.package}/"
    if lf == "dotnet":
        return "https://dotnet.microsoft.com/download/dotnet"
    return ""


def _component_row(c: Component, pin: Pin, lk: Lookups, now: datetime, cfg: dict, prs: list[dict] | None) -> dict:
    row = {"id": pin.key, "name": pin.name, "type": c.type, "pinned": pin.pinned, "latest": "", "days_behind": None,
           "updated_by": c.updated_by, "pending_pr": "", "state": "PASS", "note": "", "security": "", "file": pin.file,
           "release_url": release_url(c, pin)}
    if pin.problem:
        # A listed component that nothing uses is stale inventory: warn. Anything else unreadable: ERROR.
        row.update(state="WARN" if pin.pinned == "not used" else "ERROR", note=pin.problem)
        return row
    if c.latest_from in (None, "none"):
        row.update(state="NOT_TRACKED", latest="-", note=c.reason)
        return row
    channel_warn = ""
    if c.type == "harness" and isinstance(c.latest_from, dict) and c.latest_from.get("github_release"):
        # 4.0.0: the harness release, on the repo's channel (updates.yml harness_channel). A stable
        # repo never sees a beta (so it is never behind because one exists); a beta repo sees both,
        # and a beta pin is WARN once its final (or a newer final) has shipped.
        channel = str(cfg.get("harness_channel") or "stable")
        hv = parse_harness_version(pin.version)
        if hv is None:
            row.update(state="ERROR", note=f"pinned version {pin.version or pin.pinned!r} is not X.Y.Z or X.Y.Z-beta.N")
            return row
        try:
            hrels = harness_releases(lk.gh_get, c.latest_from["github_release"])
        except LookupFailed as exc:
            row.update(state="ERROR", note=str(exc))
            return row
        rels = [r for r, _ in hrels if channel_allows(channel, r.version)]
        if not rels:
            row.update(state="ERROR", note=f"no {channel} release of {c.latest_from['github_release']} could be read")
            return row
        pv = astuple(hv)
        st, _, why = harness_release_state(pin.version, [(r.version, pre) for r, pre in hrels], channel)
        channel_warn = why if st == "WARN" else ""
    else:
        pv = vtuple(pin.version)
        if not pv:
            row.update(state="ERROR", note=f"pinned version {pin.version or pin.pinned!r} cannot be compared")
            return row
        try:
            rels = _releases(c, pin, lk)
        except LookupFailed as exc:
            row.update(state="ERROR", note=str(exc))
            return row
    latest = max(rels, key=lambda r: _pad(r.vt))
    newer_rels = [r for r in rels if newer(r.vt, pv)]
    row["latest"] = latest.version
    if newer_rels:
        first = min((r.published for r in newer_rels if r.published), default=None)
        row["days_behind"] = int((now - first).total_seconds() // 86400) if first else None
    # Pending update pull request for this component (title or body names the package).
    needle = (pin.package or c.id).lower()
    for pr in prs or []:
        text = f"{pr.get('title', '')}\n{pr.get('body') or ''}".lower()
        if needle and needle in text:
            opened = pr.get("_waiting_since") or _ts(pr.get("created_at"))
            age = int((now - opened).total_seconds() // 86400) if opened else 0
            group = pr_group(pr)
            row["pending_pr"] = f"#{pr.get('number')}" + (f" ({group})" if group else "") + f", open {age} days"
            row["_pr_age"] = age
            break
    # Security: a GitHub advisory that affects the pinned version.
    fix_waiting, unfixed = [], []
    if c.latest_from == "dotnet":
        fix_waiting = [f"security release {r.version}" for r in newer_rels if r.security]
        row["security"] = "checked (.NET release metadata)"
    elif c.advisories.get("ecosystem") and (c.advisories.get("package") or pin.package):
        pkg = c.advisories.get("package") or pin.package
        try:
            advs = advisories_for(lk.gh_get, c.advisories["ecosystem"], pkg, pin.version.lstrip("vV"))
        except LookupFailed as exc:
            row.update(state="ERROR", note=str(exc))
            return row
        row["security"] = "checked (GitHub advisories)"
        for a in advs:
            if a["patched"]:
                fix_waiting.append(f"{a['ghsa']} ({a['severity']}) fixed in {a['patched']}")
            else:
                unfixed.append(f"{a['ghsa']} ({a['severity']}) has no fixed release")
    else:
        row["security"] = "not detectable (no advisory source)"
    behind_warn = int(cfg.get("behind_warn_days", 60))
    pr_warn = int(cfg.get("pr_open_warn_days", 14))
    notes = []
    if fix_waiting:
        row["state"] = "FAIL"
        notes.append("security fix waiting: " + "; ".join(fix_waiting[:3]))
    if unfixed:
        notes.append("; ".join(unfixed[:3]))
    days = row["days_behind"]
    if row["state"] != "FAIL":
        if (days is not None and days > behind_warn) or unfixed or row.get("_pr_age", 0) > pr_warn:
            row["state"] = "WARN"
        elif newer_rels:
            row["state"] = "BEHIND"
    if days is not None and days > behind_warn:
        notes.append(f"{days} days behind (limit {behind_warn})")
    if row.get("_pr_age", 0) > pr_warn:
        notes.append(f"update pull request open {row['_pr_age']} days (limit {pr_warn})")
    if channel_warn:
        if row["state"] != "FAIL":
            row["state"] = "WARN"
        notes.append(channel_warn)
    row.pop("_pr_age", None)
    row["note"] = "; ".join(notes) or (c.reason if c.reason else "")
    return row


def _job_rows(cfg_updates: U.UpdatesConfig, runs: list[dict] | None, runs_error: str, prs: list[dict] | None,
              prs_error: str, now: datetime, cfg: dict, schedule: dict[str, str],
              present: set[str] | None = None, idle: set[str] | None = None) -> list[dict]:
    """present: the app ecosystems with a manifest in the repo (None: unknown, treat all as present).
    idle: the job ids with nothing Dependabot could update (updates.nothing_to_update)."""
    parsed, unparsed = [], 0
    for r in runs or []:
        p = parse_run_title(r.get("display_title") or r.get("name") or "")
        if p is None:
            unparsed += 1
        else:
            parsed.append((p, r))
    rows = []
    for j in cfg_updates.jobs:
        limit = _run_limit(cfg, cfg_updates, j)
        pr_warn = _pr_warn(cfg, cfg_updates, j)
        same_eco = [j2 for j2 in cfg_updates.jobs if j2.ecosystem == j.ecosystem]
        mine = [r for (eco, dirs), r in parsed
                if eco == j.ecosystem and (j.matches(eco, dirs) or len(same_eco) == 1)]
        ok = [r for r in mine if r.get("conclusion") == "success"]
        last_any = max((r.get("created_at", "") for r in mine), default="")
        last_ok = max((r.get("updated_at") or r.get("created_at", "") for r in ok), default="")
        my_prs = [p for p in prs or [] if pr_job(p, cfg_updates.jobs) is j]
        since = {id(p): p.get("_waiting_since") or _ts(p.get("created_at")) for p in my_prs}
        ages = [int((now - t).total_seconds() // 86400) for t in since.values() if t]
        dated = [p for p in my_prs if since[id(p)]]
        oldest = min(dated, key=lambda p: since[id(p)]) if dated else None
        kinds = {}
        for p in my_prs:
            k = U.group_kind(pr_group(p)) or "single package"
            kinds[k] = kinds.get(k, 0) + 1
        row = {"id": j.id, "name": j.name, "covers": j.covers, "ecosystem": j.ecosystem, "directories": j.directories,
               "schedule": schedule.get(j.id, ""), "last_run": last_any[:16].replace("T", " "),
               "last_success": last_ok[:16].replace("T", " "), "open_prs": len(my_prs) if prs is not None else None,
               "oldest_pr_days": max(ages) if ages else None,
               "open_pr_kinds": ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())),
               "auto_merge": "Off: never (docker images)" if j.ecosystem in U.NEVER_AUTO_MERGE_ECOSYSTEMS else
               {"off": "Off", "patch": "Patch only", "patch-and-minor": "Patch and minor"}[j.auto_merge],
               "kind": j.kind, "version_updates": j.version_updates,
               "state": "PASS", "note": ""}
        if j.kind == "app" and not j.versions_on:
            # The team's choice: no version update pull requests, so no run is expected. Security
            # updates (grouped, never auto-merged) and alerts (EST-07, NuGet Audit) still come.
            if not ok:
                row.update(state="NOT_TRACKED", note="app version updates off (team setting, updates.yml); "
                                                     "security updates and alerts still on")
        elif j.kind == "app" and present is not None and j.ecosystem not in present:
            # An app job for an ecosystem the repo does not use (the npm job in a repo with no
            # package.json): Dependabot has nothing to update, so no run is expected.
            if not ok:
                row.update(state="NOT_TRACKED", note=f"no {j.ecosystem} manifest in this repo (nothing to update)")
        elif idle and j.id in idle and runs is not None and not mine and not unparsed:
            # A docker job whose Dockerfiles are all FROM scratch: no image reference to update, so no
            # run is expected. A run that exists is judged as usual (a failed one still fails).
            row.update(state="NOT_TRACKED", note="nothing to update (every FROM is scratch); no run expected")
        elif runs is None:
            row.update(state="ERROR", note=runs_error)
        elif not ok:
            if unparsed and not mine:
                row.update(state="ERROR", note=f"{unparsed} Dependabot run title(s) could not be read; cannot tell if this job ran")
            else:
                row.update(state="FAIL", note=f"no successful run in {limit} days" + (f" ({len(mine)} run(s), none succeeded)" if mine else ""))
        sec = sorted((r for r in mine if security_run_deps(r.get("display_title") or r.get("name") or "") is not None),
                     key=lambda r: r.get("created_at", ""))
        if sec and sec[-1].get("conclusion") == "failure" and row["state"] in ("PASS", "NOT_TRACKED"):
            # A failed security update opens no pull request and is otherwise silent (the test app,
            # 15 Dec 2026). EST-07 fails on the alerts themselves with the GHSA and Dependabot's error.
            deps = sorted(set(security_run_deps(sec[-1].get("display_title") or sec[-1].get("name") or "") or []))
            row.update(state="WARN", note=f"last security update run failed ({sec[-1].get('created_at', '')[:16].replace('T', ' ')}, "
                                          f"{', '.join(deps[:6])}{' and more' if len(deps) > 6 else ''}); "
                                          "EST-07 lists the alerts and Dependabot's error type")
        if row["state"] == "PASS" and ages and max(ages) > pr_warn:
            what = f"#{oldest.get('number')}" + (f" ({pr_group(oldest)})" if pr_group(oldest) else "") if oldest else ""
            row.update(state="WARN", note=f"update pull request {what} open {max(ages)} days (limit {pr_warn})".replace("  ", " "))
        if prs is None and row["state"] == "PASS":
            row.update(state="ERROR", note=prs_error)
        rows.append(row)
    return rows


def _run_limit(cfg: dict, upd: U.UpdatesConfig, job: U.UpdateJob | None = None) -> int:
    """estate.yml max_days_since_update_run, else from the job's interval (weekly: 8). Without a
    job: the longest of all jobs (how far back to read runs)."""
    v = cfg.get("max_days_since_update_run")
    if v is not None:
        return int(v)
    if job is not None:
        return U.run_limit_days(job, upd.schedule)
    return max([upd.schedule.run_limit_days()] + [U.run_limit_days(j, upd.schedule) for j in upd.jobs])


def _pr_warn(cfg: dict, upd: U.UpdatesConfig, job: U.UpdateJob | None = None) -> int:
    """estate.yml pr_open_warn_days, else from the job's interval (weekly: 14)."""
    v = cfg.get("pr_open_warn_days")
    if v is not None:
        return int(v)
    return U.pr_open_warn_days(job, upd.schedule) if job is not None else upd.schedule.pr_open_warn_days()


def _schedules(dependabot_yml: Path, cfg_updates: U.UpdatesConfig) -> dict[str, str]:
    out = {}
    try:
        data = load_yaml(dependabot_yml)
    except PolicyError:
        return out
    for u in data.get("updates") or []:
        eco = U.norm_ecosystem(u.get("package-ecosystem", ""))
        dirs = [U.norm_dir(d) for d in (u.get("directories") or [u.get("directory", "/")])]
        s = u.get("schedule") or {}
        text = f"{str(s.get('interval', '?')).capitalize()}" + (f", {str(s.get('day', '')).capitalize()[:3]}" if s.get("day") else "") \
            + (f" {s.get('time')}" if s.get("time") else "")
        cd = (u.get("cooldown") or {}).get("default-days")
        if cd is not None:
            text += f", cooldown {cd} days"
        for j in cfg_updates.jobs:
            if j.ecosystem == eco and sorted(j.directories) == sorted(dirs):
                out[j.id] = text if j.versions_on else "Security updates only (app version updates off)"
    return out


BRANCH_CALLED = ("pr-gate.yml", "codeql.yml", "dependabot-auto-merge.yml")


def caller_branch_problems(repo: Path, branch: str) -> list[tuple[str, str]]:
    """(file, problem) for each workflow that calls the harness pr-gate, codeql or dependabot-auto-merge
    and whose pull_request or push trigger leaves out the default branch: with `branches: [main]` on a
    repo whose default branch is master, the gate never runs and nothing turns red. No `branches:`
    filter means every branch."""
    import fnmatch
    out = []
    for f in sorted((Path(repo) / ".github" / "workflows").glob("*.y*ml")):
        try:
            doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            continue
        if not isinstance(doc, dict):
            continue
        calls = [str(j.get("uses", "")) for j in (doc.get("jobs") or {}).values() if isinstance(j, dict)]
        if not any(u.partition("@")[0].rsplit("/", 1)[-1] in BRANCH_CALLED and "/.github/workflows/" in u for u in calls):
            continue
        on = doc.get("on", doc.get(True))
        if not isinstance(on, dict):
            continue
        rel = str(f.relative_to(repo))
        for event in ("pull_request", "push"):
            if event not in on or not isinstance(on[event], dict):
                continue
            pats = on[event].get("branches")
            ignore = on[event].get("branches-ignore")
            if pats is not None:
                pats = [pats] if isinstance(pats, str) else list(pats)
                if not any(fnmatch.fnmatchcase(branch, str(x)) for x in pats):
                    out.append((rel, f"{event} runs on {pats}, not the default branch {branch}: set branches: [{branch}]"))
            elif ignore is not None:
                ignore = [ignore] if isinstance(ignore, str) else list(ignore)
                if any(fnmatch.fnmatchcase(branch, str(x)) for x in ignore):
                    out.append((rel, f"{event} ignores the default branch {branch} (branches-ignore)"))
    return out


def caller_branch_rows(lk: Lookups, repo: Path, repo_name: str) -> list[dict]:
    """WARN rows for HX-VERSIONS: callers whose triggers miss the repo's default branch (read from GitHub)."""
    try:
        code, body = lk.gh_get(f"/repos/{repo_name}")
    except Exception:  # noqa: BLE001 - a lookup problem here must not hide the rest of HX-VERSIONS
        return []
    branch = str((body or {}).get("default_branch") or "") if code == 200 and isinstance(body, dict) else ""
    if not branch:
        return []
    return [{"id": "caller-branches", "name": f, "state": "WARN", "note": msg, "file": f}
            for f, msg in caller_branch_problems(repo, branch)]


_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_VCOMMENT = re.compile(r"^v?(\d+\.\d+\.\d+(?:-beta\.[1-9][0-9]*)?)$")


def tag_commit(lk: Lookups, source: str, tag: str) -> tuple[str | None, str]:
    """(commit sha, problem) for a tag in the harness source repo; an annotated tag is followed to
    its commit. problem is '' when found, 'missing' for a tag that does not exist, else the error."""
    code, body = lk.gh_get(f"/repos/{source}/git/ref/tags/{tag}")
    if code == 404:
        return None, "missing"
    if code != 200 or not isinstance(body, dict):
        return None, f"HTTP {code}"
    obj = body.get("object") or {}
    for _ in range(3):  # a tag of a tag is possible; follow a few levels
        if obj.get("type") == "commit":
            return str(obj.get("sha") or ""), ""
        if obj.get("type") != "tag":
            return None, f"tag points to a {obj.get('type')}"
        code, body = lk.gh_get(f"/repos/{source}/git/tags/{obj.get('sha')}")
        if code != 200 or not isinstance(body, dict):
            return None, f"HTTP {code}"
        obj = body.get("object") or {}
    return None, "tag chain too long"


def caller_pin_rows(lk: Lookups, repo: Path, source: str, channel: str = "stable") -> list[dict]:
    """FAIL rows for HX-VERSIONS: a caller pins the harness by a commit that is not the commit of
    the release its version comment names, names a tag the source does not have, or has no version
    comment. WF-01 accepts any 40-hex commit of the approved source at pull request time, so this is
    where an unreleased harness commit is refused (3.3.0 final fix B-02, R1-I4: a red nightly, never
    a backlog warning). A tag lookup that failed is ERROR, never PASS."""
    pins: dict[tuple[str, str], str] = {}
    prefix = f"{source.lower()}/.github/workflows/"
    for f in _workflow_files(repo):
        text = f.read_text(encoding="utf-8", errors="replace")
        for m in _USES.finditer(text):
            if m.group("ref").lower().startswith(prefix) and _SHA40.match(m.group("sha")):
                pins.setdefault((m.group("sha"), (m.group("comment") or "").strip()), f.relative_to(repo).as_posix())
    rows, seen = [], {}
    for (sha, comment), rel in sorted(pins.items(), key=lambda kv: kv[1]):
        vm = _VCOMMENT.match(comment)
        base = {"id": "harness-pin", "name": rel, "file": rel}
        if not vm:
            rows.append({**base, "state": "FAIL", "note": f"harness pinned at {sha[:12]} without a '# vX.Y.Z' comment: "
                                                          "cannot tell whether it is a release; pin a release commit with its version comment"})
            continue
        tag = f"v{vm.group(1)}"
        wrong = pin_channel_problem(vm.group(1), channel)
        if wrong:   # 4.0.0: a beta pin only on the beta channel
            rows.append({**base, "state": "FAIL", "note": f"harness pinned at {sha[:12]} '# {comment}': {wrong}"})
            continue
        if tag not in seen:
            try:
                seen[tag] = tag_commit(lk, source, tag)
            except Exception as exc:  # noqa: BLE001 - a lookup problem must not hide the rest of HX-VERSIONS
                seen[tag] = (None, type(exc).__name__)
        commit, problem = seen[tag]
        if problem == "missing":
            rows.append({**base, "state": "FAIL", "note": f"harness pinned at {sha[:12]} '# {comment}', but {source} has no tag {tag}: "
                                                          "not a release"})
        elif problem:
            rows.append({**base, "state": "ERROR", "note": f"could not read tag {tag} of {source}: {problem}"})
        elif commit != sha:
            rows.append({**base, "state": "FAIL", "note": f"harness pinned at {sha[:12]} '# {comment}', which is not the "
                                                          f"{tag} release commit ({commit[:12]}): pin the release commit"})
    return rows


def hx_versions(repo: Path, repo_name: str, lk: Lookups, now: datetime, cfg: dict, tokens: dict[str, str] | None = None,
                updates_path: Path | None = None, harness_source: str = "", home: Path | None = None) -> tuple[Outcome, Report]:
    """harness_source set: a product repo's run. The inventory is the product's own pins
    (config/versions.product.yml: the harness release in its callers, the app SDK), and the
    harness's own inventory and workflow coverage are left to the harness repo's nightly."""
    repo = Path(repo)
    rep = Report(harness_version=harness_version(), generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    try:
        if harness_source:
            comps = load_inventory(Path(home or repo / "harness") / "config" / "versions.product.yml")
            for c in comps:
                if c.id == "@harness":
                    c.id, c.latest_from = harness_source, {"github_release": harness_source}
        else:
            comps = load_inventory(repo / "harness" / "versions.yml")
        upd = U.load_updates(updates_path or repo / "harness" / "config" / "updates.yml")
        entries = U.dependabot_entries(repo / ".github" / "dependabot.yml")
    except PolicyError as exc:
        return Outcome("ERROR", "configuration_error", detail=str(exc)[:300]), rep
    rep.inventory = (([] if harness_source else coverage(repo, comps)) + U.config_drift(upd, entries) + U.schedule_drift(upd, repo / ".github" / "dependabot.yml")
                     + U.manifest_coverage(repo, repo / ".github" / "dependabot.yml"))
    job_ids = {j.id for j in upd.jobs}
    for c in comps:
        if c.updated_by != "manual" and c.updated_by not in job_ids:
            rep.inventory.append(f"{'versions.product.yml' if harness_source else 'harness/versions.yml'}: {c.id} updated_by {c.updated_by} is not a job in updates.yml or manual")

    since = now - timedelta(days=_run_limit(cfg, upd))
    runs, runs_error = None, ""
    try:
        runs = dependabot_runs(lk.gh_get, repo_name, since)
    except LookupFailed as exc:
        runs_error = str(exc)
    prs, prs_error = None, ""
    try:
        prs = dependabot_prs(lk.gh_get, repo_name)
    except LookupFailed as exc:
        prs_error = str(exc)
    if prs:
        try:
            closed = dependabot_closed_prs(lk.gh_get, repo_name)
        except LookupFailed:
            closed = []  # ages then count from each pull request's own opening: never older than true
        for p in prs:
            p["_waiting_since"] = waiting_since(p, closed)
    present = {eco for eco, _ in U.find_manifests(repo)}
    idle = {j.id for j in upd.jobs if U.nothing_to_update(repo, j)}
    rep.jobs = _job_rows(upd, runs, runs_error, prs, prs_error, now, cfg, _schedules(repo / ".github" / "dependabot.yml", upd),
                         present, idle)

    usage = scan_usage(repo)
    cfg = {**cfg, "pr_open_warn_days": _pr_warn(cfg, upd), "harness_channel": upd.harness_channel}
    for c in comps:
        # Pending pull requests are looked for among the component's own update job only.
        mine = [p for p in prs or [] if (pr_job(p, upd.jobs) or U.UpdateJob("", "", "", [])).id == c.updated_by]
        for pin in resolve_pins(repo, c, usage):
            rep.components.append(_component_row(c, pin, lk, now, cfg, mine))

    if tokens and lk.token_probe:
        rep.tokens = token_rows(lk.token_probe, tokens, now, int(cfg.get("token_warn_days", 14)))

    if harness_source:
        rep.callers = caller_branch_rows(lk, repo, repo_name) + caller_pin_rows(lk, repo, harness_source, upd.harness_channel)

    rows = rep.components + rep.jobs + rep.tokens + rep.callers
    fails = [r for r in rows if r["state"] == "FAIL"]
    warns = [r for r in rows if r["state"] == "WARN"]
    infra = [r for r in rows if r["state"] == "ERROR"]
    counted = [r for r in rows if r["state"] != "NOT_TRACKED"]
    total = len(counted) + 1  # + the inventory check
    passed = sum(1 for r in counted if r["state"] in ("PASS", "BEHIND")) + (0 if rep.inventory else 1)
    new = len(fails) + len(rep.inventory)
    rep.summary = {
        "components": len(rep.components),
        "tracked": sum(1 for r in rep.components if r["state"] != "NOT_TRACKED"),
        "behind": sum(1 for r in rep.components if r["state"] in ("BEHIND", "WARN", "FAIL") and r.get("days_behind") is not None),
        "security_waiting": sum(1 for r in rep.components if r["state"] == "FAIL"),
        "jobs": len(rep.jobs), "jobs_ok": sum(1 for r in rep.jobs if r["state"] in ("PASS", "WARN")),
        "fail": len(fails), "warn": len(warns), "infra": len(infra), "inventory_problems": len(rep.inventory),
    }

    def label(r):
        return f"{r.get('name') or r.get('id')}: {r.get('note') or r['state']}"
    error_note = f" (also ERROR: {'; '.join(label(r) for r in infra[:4])})" if infra else ""
    if new:
        reasons = []
        if any(r in rep.jobs for r in fails):
            reasons.append("update_job_missed")
        if any(r in rep.components and r["state"] == "FAIL" for r in fails):
            reasons.append("security_fix_waiting")
        if any(r in rep.callers and r.get("id") == "harness-pin" for r in fails):
            reasons.append("harness_pin_not_release")   # 4.0.0: also a beta pin on the stable channel
        if rep.inventory:
            reasons.append("inventory_drift")
        detail = "; ".join([label(r) for r in fails[:6]] + rep.inventory[:4]) + error_note
        o = Outcome("FAIL", "+".join(reasons) or "versions_need_action", passed, total, new_findings=new,
                    backlog_findings=len(warns), detail=detail)
    elif infra:
        o = Outcome("ERROR", "lookup_failed", passed, total, backlog_findings=len(warns),
                    detail="; ".join(label(r) for r in infra[:6]))
    elif warns:
        o = Outcome("FAIL", "behind_or_waiting", passed, total, backlog_findings=len(warns),
                    detail="; ".join(label(r) for r in warns[:6]))
    else:
        o = Outcome("PASS", "ok", total, total, detail=f"{rep.summary['tracked']} components tracked, {len(rep.jobs)} update jobs ran")
    o.findings = [{"file": r.get("file") or None, "line": None, "message": f"{r['state']} {label(r)}"}
                  for r in fails + infra + warns] + [{"file": None, "line": None, "message": p} for p in rep.inventory]
    return o, rep
