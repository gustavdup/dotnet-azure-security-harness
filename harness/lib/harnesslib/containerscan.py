"""PR-07-DOCKER: Dockerfiles and compose files (SI-off readiness C2; test app #71, #72). Core.

PR-07 scans app.yml infra_dir with Checkov's Bicep framework only, so a product repo's Dockerfiles and
docker-compose files were never IaC-scanned. This check finds them across the repo's tracked files
(the harness tree is left out in the harness repo, as the other scope checks do; vendored folders
everywhere) and judges them:

  - Dockerfiles, names matched case-insensitively (Dockerfile, Dockerfile.*, Dockerfile-*, Dockerfile_*,
    *.Dockerfile, Containerfile, Containerfile.*, Containerfile-*, Containerfile_*; not *.dockerignore, *.md,
    *.txt): Checkov's dockerfile framework,
    with the pinned CHECKOV_IMAGE the gate already uses for PR-07 (harness/images/checkov/Dockerfile).
    A listed Dockerfile the report does not mention is a finding (never silently unscanned).
  - Compose files (any *compose*.yml/.yaml, also with .dist, .example or .sample after it, and
    stack.yml; and any other tracked YAML whose top-level services: holds an image or build): Checkov 3.4.15 has no compose framework, so the harness rules below read them (RULES).
    YAML merge keys (`<<: *base`) are resolved first, so a setting cannot hide in an anchor. A file
    that is not valid YAML is a finding.

New in 4.0.0-beta.5: it warns first. A rollout.yml that does not list it gets warn-until WARN_UNTIL
(policy.UNLISTED_DATED, 8 weeks from its release); then it blocks like any other check.

Exceptions: suppressions.yml entries with check PR-07-DOCKER and finding RULE (every file) or
RULE:path/in/repo (one file). RULE is the Checkov id (CKV_DOCKER_3) or a compose rule id
(COMPOSE-PRIVILEGED). A `checkov:skip` comment alone is a finding, as for PR-07.

  python -m harnesslib container-scan --list FILE      write the Dockerfiles for Checkov, one a line
  python -m harnesslib container-scan --report FILE    write the PR-07-DOCKER result
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path, PurePosixPath

CHECK_ID = "PR-07-DOCKER"
WARN_UNTIL = date(2027, 2, 18)          # 8 weeks from 24 Dec 2026 (rollout.yml conventions)
VENDORED = ("node_modules", "vendor", "bower_components", ".git", "bin", "obj", "packages")
_COMPOSE = re.compile(r"^(?:[^/]*compose[^/]*|(?:docker-)?stack(?:[.-][^/]*)?)\.ya?ml(?:\.(?:dist|example|sample))?$", re.I)
_SAFE_PATH = re.compile(r"^[^\x00-\x1f\x7f]+$")
NOT_SCANNED = "DOCKERFILE-NOT-SCANNED"
UNREADABLE = "COMPOSE-UNREADABLE"

# Compose rules: (id, plain message). Each one is a way out of the container onto the host, or an
# image that can change under the same name.
RULES = {
    "COMPOSE-PRIVILEGED": "privileged: true gives the container every capability of the host",
    "COMPOSE-HOST-NAMESPACE": "network_mode, pid, ipc or userns_mode host shares the host's namespace",
    "COMPOSE-DOCKER-SOCKET": "the Docker socket is mounted: the container controls the host's Docker",
    "COMPOSE-CAP-ADD": "cap_add ALL, SYS_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH or NET_ADMIN",
    "COMPOSE-UNCONFINED": "security_opt turns off seccomp, AppArmor or SELinux labels (unconfined, label:disable)",
    "COMPOSE-HOST-ROOT": "the host's / or /etc, /proc, /sys, /root, /boot or /dev is mounted",
    "COMPOSE-IMAGE-LATEST": "the image has no tag, or :latest, and no digest: it can change under the same name",
}
_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN"}
_HOST_DIRS = {"/", "/etc", "/proc", "/sys", "/root", "/boot", "/dev"}
_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock")


# ------------------------------------------------------------------ what to scan


NOT_DOCKERFILES = (".dockerignore", ".md", ".txt")     # Dockerfile.dockerignore is BuildKit's ignore file


_DOCKER_STEMS = ("dockerfile", "containerfile")


def is_dockerfile(name: str) -> bool:
    """Any name `docker build -f` is commonly given, in any case. Checkov reads only some of them; the
    others are listed anyway and become DOCKERFILE-NOT-SCANNED findings (fail closed)."""
    base = PurePosixPath(name).name.lower()
    if base.endswith(NOT_DOCKERFILES):
        return False
    return (base in _DOCKER_STEMS or base.startswith(tuple(f"{s}{c}" for s in _DOCKER_STEMS for c in ".-_"))
            or base.endswith(".dockerfile") or base.endswith(".containerfile"))


def is_compose(name: str) -> bool:
    return bool(_COMPOSE.match(PurePosixPath(name).name))


_YAML = re.compile(r"\.ya?ml$", re.I)
CONTENT_MAX_BYTES = 1_000_000


def looks_like_compose(text: str) -> bool:
    """A YAML file whose top-level services: maps a name to a mapping with image or build: a compose
    file under any name (`docker compose -f compose/prod.yml`). A file that does not parse is not one
    (a broken values file must not fail this check)."""
    import yaml
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        _flatten(root)
    except yaml.YAMLError:
        return False
    services = next((v for k, _, v in _items(root) if k == "services"), None)
    return any(k in ("image", "build") for _, _, svc in _items(services) for k, _, _ in _items(svc))


def targets(files, skip_prefixes=(), root: Path | None = None) -> tuple[list, list]:
    """(Dockerfiles, compose files): repo-relative paths, sorted. The skip prefixes (the harness tree in
    the harness repo) and vendored folders are left out. With root, any other YAML file whose content
    is a compose file (looks_like_compose) is a compose file too."""
    docker, compose = [], []
    for f in files:
        f = str(f)
        if any(f.startswith(p) for p in skip_prefixes):
            continue
        if any(part in VENDORED for part in PurePosixPath(f).parts[:-1]):
            continue
        if is_dockerfile(f):
            docker.append(f)
        elif is_compose(f):
            compose.append(f)
        elif root is not None and _YAML.search(f):
            path = Path(root) / f
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > CONTENT_MAX_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if looks_like_compose(text):
                compose.append(f)
    return sorted(docker), sorted(compose)


# ------------------------------------------------------------------ findings


@dataclass
class Found:
    rule: str
    file: str
    line: int | None
    message: str

    def sidecar(self) -> dict:
        return {"file": self.file, "line": self.line, "rule": self.rule, "message": f"{self.rule}: {self.message}"}


@dataclass
class Report:
    status: str
    reason: str
    detail: str = ""
    findings: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    scanned: int = 0


def suppression_for(active, rule: str, path: str) -> str:
    """The id of an active PR-07-DOCKER suppression covering this finding, else ''."""
    for s in active or []:
        if getattr(s, "check", "") != CHECK_ID:
            continue
        rid, _, where = str(s.finding).partition(":")
        if rid.strip() == rule and (not where.strip() or where.strip() == path):
            return s.id
    return ""


# ------------------------------------------------------------------ compose rules


def _scalar(node):
    import yaml
    return node.value if isinstance(node, yaml.ScalarNode) else None


def _flatten(root) -> None:
    """Resolve YAML merge keys (`<<: *base`, `<<: [*a, *b]`) in every mapping reachable from root, in
    place, so a setting cannot hide in an anchor. Raises yaml.YAMLError on a bad merge value."""
    import yaml
    from yaml.constructor import SafeConstructor
    flat, seen, todo = SafeConstructor(), set(), [root]
    while todo:
        node = todo.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            flat.flatten_mapping(node)
            todo += [x for kv in node.value for x in kv]
        elif isinstance(node, yaml.SequenceNode):
            todo += list(node.value)


def _items(node):
    """(key text, key node, value node) of a mapping node, the last of a repeated key winning (an
    explicit key after a merged one); [] for anything else."""
    import yaml
    if not isinstance(node, yaml.MappingNode):
        return []
    out = {}
    for k, v in node.value:
        if _scalar(k) is not None:
            out.pop(str(_scalar(k)), None)
            out[str(_scalar(k))] = (str(_scalar(k)), k, v)
    return list(out.values())


def _seq(node):
    import yaml
    if isinstance(node, yaml.SequenceNode):
        return list(node.value)
    return [node] if isinstance(node, yaml.ScalarNode) else []


def _line(node) -> int:
    return node.start_mark.line + 1


def _volume_source(node) -> str:
    """The host side of a volume (short "src:dst[:mode]" or long {type: bind, source: ...})."""
    import yaml
    if isinstance(node, yaml.MappingNode):
        d = {k: _scalar(v) for k, _, v in _items(node)}
        return str(d.get("source") or "")
    s = str(_scalar(node) or "")
    return s.split(":", 1)[0] if ":" in s else ""


def _image_floats(image: str) -> bool:
    if not image or "$" in image or "@sha256:" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def compose_findings(rel: str, text: str) -> list:
    """The RULES findings of one compose file."""
    import yaml
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        _flatten(root)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        return [Found(UNREADABLE, rel, (mark.line + 1) if mark else None,
                      "not valid YAML, so the compose rules could not read it")]
    services = next((v for k, _, v in _items(root) if k == "services"), None)
    out: list = []
    for name, knode, svc in _items(services):
        where = f"service {name}"
        for key, kn, v in _items(svc):
            val = str(_scalar(v) or "").strip()
            low = val.lower()
            if key == "privileged" and low in ("true", "yes", "on"):
                out.append(Found("COMPOSE-PRIVILEGED", rel, _line(kn), f"{where}: {RULES['COMPOSE-PRIVILEGED']}"))
            elif key in ("network_mode", "pid", "ipc", "userns_mode") and low == "host":
                out.append(Found("COMPOSE-HOST-NAMESPACE", rel, _line(kn), f"{where}: {key}: host shares the host's namespace"))
            elif key == "cap_add":
                bad = sorted({str(_scalar(c) or "").upper().removeprefix("CAP_") for c in _seq(v)} & _CAPS)
                if bad:
                    out.append(Found("COMPOSE-CAP-ADD", rel, _line(kn), f"{where}: cap_add {', '.join(bad)}"))
            elif key == "security_opt":
                for o in _seq(v):
                    s = str(_scalar(o) or "").replace("=", ":").replace(" ", "").lower()
                    if s in ("seccomp:unconfined", "apparmor:unconfined", "label:disable", "systempaths:unconfined"):
                        out.append(Found("COMPOSE-UNCONFINED", rel, _line(o), f"{where}: security_opt {s}"))
            elif key == "volumes":
                for vol in _seq(v):
                    raw = _volume_source(vol)
                    src = raw.rstrip("/") or ("/" if raw.startswith("/") else "")
                    if src in _SOCKETS:
                        out.append(Found("COMPOSE-DOCKER-SOCKET", rel, _line(vol), f"{where}: {RULES['COMPOSE-DOCKER-SOCKET']}"))
                    elif src in _HOST_DIRS:
                        out.append(Found("COMPOSE-HOST-ROOT", rel, _line(vol), f"{where}: the host's {src} is mounted"))
            elif key == "image" and _image_floats(val):
                out.append(Found("COMPOSE-IMAGE-LATEST", rel, _line(kn), f"{where}: image {val[:80]}: {RULES['COMPOSE-IMAGE-LATEST']}"))
    return out


# ------------------------------------------------------------------ Checkov's dockerfile report


def checkov_findings(report: Path, dockerfiles: list) -> tuple[list, int, str]:
    """(findings, checks passed, error reason or ''). A listed Dockerfile the report does not name is a
    finding (Checkov read no instruction of it)."""
    try:
        data = json.loads(Path(report).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], 0, "checkov_report_unreadable"
    runs = [r for r in (data if isinstance(data, list) else [data]) if isinstance(r, dict)]
    found, passed, seen, errors = [], 0, set(), 0
    for run in runs:
        if run.get("check_type") not in (None, "dockerfile"):
            continue
        s = run.get("summary") or {}
        errors += int(s.get("parsing_errors", 0) or 0)
        passed += int(s.get("passed", 0) or 0)
        res = run.get("results") or {}
        for c in res.get("passed_checks") or []:
            seen.add(str(c.get("file_path", "")).lstrip("/"))
        for kind in ("failed_checks", "skipped_checks"):
            for c in res.get(kind) or []:
                path = str(c.get("file_path", "")).lstrip("/")
                seen.add(path)
                line = (c.get("file_line_range") or [None])[0]
                msg = str(c.get("check_name") or "")
                if kind == "skipped_checks":
                    msg = (f"checkov:skip in the code is not an exception; add a {CHECK_ID} entry to suppressions.yml "
                           "or fix it")
                found.append(Found(str(c.get("check_id")), path, line, msg))
    if errors:
        return found, passed, "checkov_parsing_errors"
    for f in dockerfiles:
        if f not in seen:
            found.append(Found(NOT_SCANNED, f, None, "Checkov did not scan this Dockerfile (it reads names such as Dockerfile, "
                                                     "Dockerfile.* and *.Dockerfile with at least one instruction, not "
                                                     "Containerfile or Dockerfile-*): rename it or fix it"))
    return found, passed, ""


# ------------------------------------------------------------------ the check


def run(root: Path, dockerfiles: list, composes: list, report: Path | None, active=()) -> Report:
    if not dockerfiles and not composes:
        return Report("NOT_RUN", "not_configured", detail="no Dockerfile or compose file in this repo")
    found: list = []
    passed = 0
    if dockerfiles:
        if report is None or not Path(report).is_file():
            return Report("ERROR", "checkov_report_missing",
                          detail=f"{len(dockerfiles)} Dockerfiles but no Checkov dockerfile report")
        cf, passed, err = checkov_findings(report, dockerfiles)
        if err:
            return Report("ERROR", err, detail="the Checkov dockerfile report could not be used")
        found += cf
    for rel in composes:
        try:
            text = (Path(root) / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            found.append(Found(UNREADABLE, rel, None, "could not be read"))
            continue
        found += compose_findings(rel, text)
    kept, suppressed = [], []
    for f in found:
        sid = suppression_for(active, f.rule, f.file)
        if sid:
            suppressed.append(f"{f.rule} {f.file} ({sid})")
        else:
            kept.append(f)
    scanned = len(dockerfiles) + len(composes)
    note = f"; suppressed: {', '.join(suppressed[:5])}" if suppressed else ""
    if kept:
        short = ", ".join(f"{f.rule} {f.file}:{f.line or 0}" for f in kept[:8]) + (" ..." if len(kept) > 8 else "")
        return Report("FAIL", "new_findings", detail=short + note, findings=kept, suppressed=suppressed, scanned=scanned)
    return Report("PASS", "ok", detail=(f"{len(dockerfiles)} Dockerfiles ({passed} Checkov checks passed), "
                                        f"{len(composes)} compose files" + note), suppressed=suppressed, scanned=scanned)


def write(rep: Report, results_dir: Path, findings_dir: Path | None):
    from . import result
    if findings_dir is not None:
        result.write_findings(findings_dir, CHECK_ID, [f.sidecar() for f in rep.findings])
    if rep.status == "NOT_RUN":
        return result.not_configured(results_dir, CHECK_ID, detail=rep.detail)
    ok = rep.status == "PASS"
    return result.finish(results_dir, CHECK_ID, rep.status, rep.reason, passed=1 if ok else 0, total=1,
                         new_findings=len(rep.findings) if rep.status == "FAIL" else 0, detail=rep.detail[:400])


def _tracked(root: Path) -> list:
    import subprocess
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [f for f in out.decode("utf-8", errors="replace").split("\0") if f]


def _skip() -> tuple:
    from . import paths
    return ("harness/",) if paths.is_central() else ()


def main(a) -> int:
    """`python -m harnesslib container-scan`: --list writes the Dockerfiles (exit 0); otherwise writes the
    PR-07-DOCKER result (exit 0 when it is written: the verdict decides)."""
    from . import paths, policy, result
    root = Path(paths.repo())
    docker, compose = targets(_tracked(root), _skip(), root)
    if getattr(a, "list", ""):
        bad = [f for f in docker if not _SAFE_PATH.match(f) or f.startswith("-")]
        if bad:
            raise policy.PolicyError(f"a Dockerfile path holds a control character or starts with '-': {bad[0][:80]!r}")
        Path(a.list).write_text("".join(f + "\n" for f in docker), encoding="utf-8")
        print(f"{CHECK_ID}: {len(docker)} Dockerfiles, {len(compose)} compose files")
        return 0
    results_dir = Path(getattr(a, "results_dir", "") or os.environ.get("HARNESS_RESULTS_DIR") or "harness-out/results")
    findings_dir = Path(getattr(a, "findings_dir", "") or os.environ.get("HARNESS_FINDINGS_DIR") or results_dir.parent / "findings")
    result.start(results_dir, CHECK_ID)
    try:
        from . import __main__ as cli
        sup = policy.load_suppressions(paths.setting("suppressions.yml"), cli._today())
        rep = run(root, docker, compose, Path(a.report) if getattr(a, "report", "") else None, sup.active)
    except policy.PolicyError as exc:
        rep = Report("ERROR", "configuration_error", detail=str(exc)[:300])
    except Exception as exc:  # noqa: BLE001 - anything unexpected stays ERROR, never PASS
        rep = Report("ERROR", "harness_error", detail=f"{type(exc).__name__}: {exc}"[:300])
    r = write(rep, results_dir, findings_dir)
    print(f"{CHECK_ID}: {r.status} {r.reason} {r.detail[:300]}")
    return 0
