"""4.0.0-beta.5: no path is skipped by the secret scan (PR-04, the full scan, run-local, the hook).

`[extend] useDefault = true` brought Gitleaks' default global path allowlist into every scan: a plain
secret passed in 19 of the reviewer's 21 names (images, fonts, office files, .bin, .exe, any
node_modules folder, lock files, library-style .js names, any path holding "gitleaks.toml"). The harness
config now extends a vendored copy of the pinned version's default config whose path allowlist keeps only
`.git`. The reviewer's script (review-316, p1.sh case E) is the Docker regression test here, run through
the gate's exact steps; the rest needs neither Docker nor a network."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from harnesslib import agentpaths
from harnesslib import weaken as W

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
PR04 = HARNESS / "github" / "pr-gate" / "PR-04-gitleaks"
CONFIG = PR04 / "gitleaks.toml"
DEFAULTS = PR04 / "default" / "gitleaks.toml"
INSTALL = HARNESS / "bin" / "install-hooks.sh"
HEADER_END = "# ---- end of the harness header ----\n"
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_400_fxr10_s as S  # noqa: E402  (the gate's PR-04 steps through the pinned image)

# The reviewer's 21 names: 2 were found before (control.cs, and a.dll through a typo upstream), 19 not.
NAMES = ["a.png", "a.svg", "a.pdf", "a.bin", "a.exe", "a.dll", "a.docx", "a.ttf", "a.pdb", "a.suo",
         "node_modules/S.cs", "src/node_modules/appsettings.json", "src/gitleaks.toml.d/S.cs",
         "wwwroot/js/bootstrapper.js", "wwwroot/js/angular-settings.js", "package-lock.json", "yarn.lock",
         "Database.refactorlog", "x.gem", "cargo.sum", "control.cs"]


def _toml(p: Path) -> dict:
    return tomllib.loads(p.read_text())


def _ids(doc: dict) -> list:
    return [r["id"] for r in doc.get("rules", [])]


# ---------------------------------------------------------------- the vendored default config


def test_vendored_defaults_are_the_pinned_upstream_file_with_only_the_paths_cut():
    text = DEFAULTS.read_text()
    header, body = text.split(HEADER_END, 1)
    pin = re.search(r"zricethezav/gitleaks:(v[0-9.]+)@", (HARNESS / "images" / "gitleaks" / "Dockerfile").read_text()).group(1)
    assert re.search(rf"(?m)^#   version:  {re.escape(pin)}$", header), "re-vendor default/gitleaks.toml when the Gitleaks pin moves"
    assert f"https://raw.githubusercontent.com/gitleaks/gitleaks/{pin}/config/gitleaks.toml" in header
    sha = re.search(r"(?m)^#   sha256:   ([0-9a-f]{64}) ", header).group(1)
    removed = re.findall(r"(?m)^#REMOVED# .*$", body)
    assert len(removed) == 24
    upstream = re.sub(r"(?m)^#REMOVED# ", "", body)
    assert hashlib.sha256(upstream.encode()).hexdigest() == sha
    assert "'''(?:^|/)node_modules(?:/.*)?$'''" in upstream and "'''gitleaks\\.toml'''" in upstream


def test_vendored_defaults_keep_every_rule_and_skip_only_dot_git():
    doc = _toml(DEFAULTS)
    ids = _ids(doc)
    assert len(ids) == len(set(ids)) == 222                     # Gitleaks v8.30.1's default rule count
    assert doc["allowlist"]["paths"] == [r"(?:^|/)\.git$"]
    assert "extend" not in doc and doc["allowlist"]["regexes"] and doc["allowlist"]["stopwords"]


def test_harness_config_extends_the_vendored_file_by_its_absolute_mount_path():
    doc = _toml(CONFIG)
    assert doc["extend"] == {"path": "/harness/" + DEFAULTS.relative_to(HARNESS).as_posix()}
    assert not set(_ids(doc)) & set(_ids(_toml(DEFAULTS))), "a harness rule id would replace a default rule"
    for p in HARNESS.rglob("*gitleaks*.toml"):
        assert not (_toml(p).get("extend") or {}).get("useDefault"), p   # Gitleaks' own path allowlist would come back


def test_every_gitleaks_run_mounts_the_harness_at_slash_harness():
    # The extend path is read from Gitleaks' working directory, so it is absolute: each docker run that
    # passes the PR-04 config must mount the harness at /harness.
    files = [ROOT / ".github/workflows/pr-gate.yml", ROOT / ".github/workflows/full-scan.yml",
             ROOT / ".github/workflows/self-improve.yml", HARNESS / "validate/run-local.sh"]
    seen = 0
    for f in files:
        lines = f.read_text().splitlines()
        for i, line in enumerate(lines):
            if "--config /harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml" not in line:
                continue
            seen += 1
            start = max(j for j in range(i + 1) if "docker run" in lines[j])
            assert re.search(r'"\$HARNESS_HOME":/harness:ro', "\n".join(lines[start:i + 1])), (f.name, i + 1)
    assert seen == 10                                         # 3 gate, 3 full scan, 1 self-improve, 3 run-local


def test_both_config_files_are_agent_locked():
    for p in (CONFIG, DEFAULTS):
        assert agentpaths.is_locked(p.relative_to(ROOT).as_posix())
    assert agentpaths.is_locked(".githooks/gitleaks.toml")


# ---------------------------------------------------------------- the hook's merged file


def _install(tmp_path: Path) -> Path:
    r = tmp_path / "app"
    r.mkdir()
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    p = subprocess.run(["sh", str(INSTALL), "--target", str(r), "--no-enable"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return r / ".githooks" / "gitleaks.toml"


def test_hook_gets_one_self_contained_file_with_the_gates_rules_and_allowlists(tmp_path):
    merged = _install(tmp_path)
    doc, gate, defaults = _toml(merged), _toml(CONFIG), _toml(DEFAULTS)
    assert "extend" not in doc and doc["title"] == defaults["title"]
    assert _ids(doc) == _ids(defaults) + _ids(gate) and len(set(_ids(doc))) == len(_ids(doc))
    assert doc["rules"][len(defaults["rules"]):] == gate["rules"]
    assert "allowlist" not in doc and doc["allowlists"] == [defaults["allowlist"]] + gate["allowlists"]
    assert merged.read_text().splitlines()[0].startswith("# Written by the security harness")


def test_install_refuses_a_tree_without_the_vendored_file(tmp_path):
    tree = tmp_path / "h"
    shutil.copytree(HARNESS / "bin", tree / "bin")
    shutil.copytree(HARNESS / "templates" / "githooks", tree / "templates" / "githooks")
    (tree / "github/pr-gate/PR-04-gitleaks").mkdir(parents=True)
    shutil.copy(CONFIG, tree / "github/pr-gate/PR-04-gitleaks/gitleaks.toml")
    r = tmp_path / "app"
    r.mkdir()
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    p = subprocess.run(["sh", str(tree / "bin/install-hooks.sh"), "--target", str(r), "--no-enable"], capture_output=True, text=True)
    assert p.returncode == 2 and "default/gitleaks.toml" in p.stderr and not (r / ".githooks/gitleaks.toml").exists()


# ---------------------------------------------------------------- HX-BOTPR: a bot cannot undo it


def _w(tmp_path, rel, before, after):
    b, h = tmp_path / "base", tmp_path / "head"
    for root, text in ((b, before), (h, after)):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return {(f.rule, f.detail.split(" ")[0]) for f in W.detect(b, h, [rel])}


def test_weakening_the_extend_path_or_the_vendored_file_is_caught(tmp_path):
    gate, rel = CONFIG.read_text(), CONFIG.relative_to(ROOT).as_posix()
    path = _toml(CONFIG)["extend"]["path"]
    assert ("scope_narrowed", "extend.path") in _w(tmp_path / "a", rel, gate, gate.replace(f'path = "{path}"\n', ""))
    assert ("scope_narrowed", "extend.path") in _w(tmp_path / "b", rel, gate, gate.replace(path, "/tmp/empty.toml"))
    assert ("scope_narrowed", "extend.useDefault") in _w(tmp_path / "c", rel, 'title = "t"\n[extend]\nuseDefault = true\n',
                                                         'title = "t"\n[extend]\npath = "/x.toml"\n')
    d, drel = DEFAULTS.read_text(), DEFAULTS.relative_to(ROOT).as_posix()
    grown = d.replace("paths = [\n", "paths = [\n    '''(?i)\\.png$''',\n", 1)
    assert ("allowlist_added", "1") in _w(tmp_path / "d", drel, d, grown)
    cut = d.replace('[[rules]]\nid = "github-pat"', '[[rules]]\nid = "github-pat-x"', 1)
    assert ("scope_narrowed", "rules") in _w(tmp_path / "e", drel, d, cut)
    assert _w(tmp_path / "f", rel, gate, gate + "\n") == set()


# ---------------------------------------------------------------- with the pinned Gitleaks (Docker)

docker = pytest.mark.skipif(not S._docker_ok(), reason="no Docker (the pinned Gitleaks image)")


def _secret_line() -> str:
    return f'T="{S.TOKEN}";\n'


def _plant_names(tmp_path: Path) -> tuple[Path, str]:
    r, base = S.new_repo(tmp_path)
    for n in NAMES:
        (r / n).parent.mkdir(parents=True, exist_ok=True)
        (r / n).write_text(_secret_line())
    S.git(r, "add", "-f", "-A")                                   # node_modules may be ignored
    S.git(r, "commit", "-qm", "add")
    return r, base


def _files(report: Path, strip: str = "/repo/") -> set:
    return {f["File"].removeprefix(strip) for f in json.loads(report.read_text())}


def _gitleaks(*args, mounts=()) -> subprocess.CompletedProcess:
    m = [x for src, dst in mounts for x in ("-v", f"{src}:{dst}")]
    return subprocess.run(["docker", "run", "--rm", *m, S._gitleaks_image(), *args], capture_output=True, text=True, timeout=600)


@docker
def test_review_316_every_name_is_found_in_git_and_dir_mode_through_the_gate(tmp_path):
    r, base = _plant_names(tmp_path)
    counts, o = S.gate_pr04(r, f"{base}..HEAD", tmp_path)
    gl = tmp_path / "rt" / "gitleaks"
    assert _files(gl / "git.json", "") == set(NAMES), counts     # git mode reports repo paths
    assert _files(gl / "dir.json") == set(NAMES), counts
    assert (o.status, o.reason) == ("FAIL", "secrets_found")
    assert {f["file"] for f in o.findings} >= set(NAMES)


@docker
def test_a_nul_padded_secret_in_a_png_or_a_font_is_found_in_its_copy(tmp_path):
    # The original limit (README): scan-prep wrote a NUL-free copy of a.png, then Gitleaks skipped it by name.
    r, base = S.new_repo(tmp_path)
    sig = {"a.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "fonts/a.ttf": b"\x00\x01\x00\x00\x00\x0c\x00\x80"}
    for n, head in sig.items():
        (r / n).parent.mkdir(parents=True, exist_ok=True)
        (r / n).write_bytes(head + b"\x00" * 64 + _secret_line().encode() + b"\x00" * 16)
    S.commit(r, "add")
    counts, o = S.gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["encoded"] >= 2, counts
    assert (o.status, o.reason) == ("FAIL", "secrets_found") and {f["file"] for f in o.findings} == set(sig)


@docker
def test_the_hooks_merged_file_finds_every_name_in_staged_changes(tmp_path):
    merged = _install(tmp_path)
    r, _ = S.new_repo(tmp_path, "staged")
    for n in NAMES:
        (r / n).parent.mkdir(parents=True, exist_ok=True)
        (r / n).write_text(_secret_line())
    S.git(r, "add", "-f", "-A")
    out = tmp_path / "out"
    out.mkdir()
    p = _gitleaks("git", "--pre-commit", "--staged", "/repo", "--config", "/cfg/gitleaks.toml", "--report-format", "json",
                  "--report-path", "/out/hook.json", "--redact", "--exit-code", "0", "--no-banner",
                  mounts=((r, "/repo"), (merged.parent, "/cfg:ro"), (out, "/out")))
    assert p.returncode == 0, p.stderr[-2000:]
    assert _files(out / "hook.json", "") == set(NAMES)


@docker
def test_no_finding_on_the_fixture_app_or_on_any_gitleaks_config(tmp_path):
    # The configs are scanned now (no "gitleaks.toml" path skip): their own rule lines must not match.
    merged = _install(tmp_path)
    scan = tmp_path / "scan"
    shutil.copytree(ROOT / "fixture-app", scan / "fixture-app")
    shutil.copytree(PR04, scan / "PR-04-gitleaks")
    shutil.copy(merged, scan / "hook-gitleaks.toml")
    out = tmp_path / "out"
    out.mkdir()
    p = _gitleaks("dir", "/repo", "--config", "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml", "--report-format", "json",
                  "--report-path", "/out/r.json", "--exit-code", "0", "--no-banner",
                  mounts=((scan, "/repo:ro"), (HARNESS, "/harness:ro"), (out, "/out")))
    assert p.returncode == 0, p.stderr[-2000:]
    assert json.loads((out / "r.json").read_text()) == []


@docker
def test_the_content_allowlists_hide_exactly_their_line_shape(tmp_path):
    """Each allowlist was added for a false positive measured on real files; the same rule still fires
    on a value next to it."""
    h = lambda s: base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()   # noqa: E731
    key = S.TOKEN.removeprefix("ghp_")[::-1]                                     # built at run time, no secret in this file
    pw, bedrock = '"123' + 'qwe"', "bedrock-api-key-" + "YmVkcm9jay5hbWF6b25hd3MuY29t"   # split: this file is scanned too
    files = {
        "cfg/rules.toml": (f'keywords = [{pw}]\n'
                           f"regex = '''{bedrock}'''\n"
                           f'admin = {pw}\n'
                           f'k = "{bedrock}"\n'),
        "web/package-lock.json": ('{\n  "dependencies": {\n    "parse-passwd": "^1.0.0",\n'
                                  f'    "DbPassword": "Hunter2-{key[:8]}",\n    "db-password": "{key[:12]}"\n  }}\n}}\n'),
        "tools/go.sum": (f"golang.org/x/oauth2 v0.37.0 h1:{h('a')}\nk8s.io/api v0.21.3/go.mod h1:{h('b')}\n"
                         f'api_key = "{key}"\n'),
        "wwwroot/lib/axios/axios.js": f'var allOwnKeys = _ref4.allOwnKeys;\nvar apiKey = "{key}";\n',
    }
    for rel, text in files.items():
        (tmp_path / "scan" / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "scan" / rel).write_text(text)
    out = tmp_path / "out"
    out.mkdir()
    p = _gitleaks("dir", "/repo", "--config", "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml", "--report-format", "json",
                  "--report-path", "/out/r.json", "--exit-code", "0", "--no-banner",
                  mounts=((tmp_path / "scan", "/repo:ro"), (HARNESS, "/harness:ro"), (out, "/out")))
    assert p.returncode == 0, p.stderr[-2000:]
    got = {(f["File"].removeprefix("/repo/"), f["StartLine"]) for f in json.loads((out / "r.json").read_text())}
    assert got == {("cfg/rules.toml", 3), ("cfg/rules.toml", 4), ("web/package-lock.json", 4), ("web/package-lock.json", 5),
                   ("tools/go.sum", 3), ("wwwroot/lib/axios/axios.js", 2)}, got


def test_the_image_build_keeps_the_vendored_file():
    # harness/Dockerfile copies the whole folder; image-tree-check compares every tracked file. No ignore
    # pattern may leave the vendored rules out (Gitleaks would then stop with "failed to load extended config").
    import fnmatch
    rel = DEFAULTS.relative_to(HARNESS).as_posix()
    for ignore in (HARNESS / ".dockerignore", HARNESS / "Dockerfile.dockerignore"):
        if not ignore.exists():
            continue
        for pat in (ln.strip() for ln in ignore.read_text().splitlines()):
            if pat and not pat.startswith("#"):
                assert not fnmatch.fnmatch(rel, pat) and not fnmatch.fnmatch(rel, pat.rstrip("/") + "/*"), (ignore.name, pat)


@docker
def test_without_the_vendored_file_gitleaks_stops_instead_of_passing(tmp_path):
    h = tmp_path / "harness" / "github" / "pr-gate" / "PR-04-gitleaks"
    h.mkdir(parents=True)
    shutil.copy(CONFIG, h / "gitleaks.toml")
    (tmp_path / "scan").mkdir()
    (tmp_path / "scan" / "S.cs").write_text(_secret_line())
    p = _gitleaks("dir", "/repo", "--config", "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml", "--exit-code", "0", "--no-banner",
                  mounts=((tmp_path / "scan", "/repo:ro"), (tmp_path / "harness", "/harness:ro")))
    assert p.returncode != 0 and "failed to load extended config" in p.stderr + p.stdout
