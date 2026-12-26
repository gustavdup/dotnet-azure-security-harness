"""4.0.0-beta.5 release review round 11 (FIX11): the upgrade lists match, the Full security scan fails on
binaries too large to scan and counts tree copies as current code, the selftest job's Gitleaks image and
limit, the harness repo's Dockerfile lock in the agent guard hook and the agent instructions block.
Synthetic repos only (tmp_path)."""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import agentpaths, agentsmd, versions
from harnesslib import fullscan as F

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
GUARD = HARNESS / "selfimprove" / "hooks" / "harness-guard.py"
TOKEN = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"


# ---------------------------------------------------------------- FIX11-1: no new ShellCheck finding against main


def test_req_check_has_no_tr_set_with_a_repeated_target():
    """SC2020 (tr replaces sets of characters, not words): ' \\n' to '\\n\\n' was new against main."""
    text = (HARNESS / "bin" / "req-check.sh").read_text()
    assert "tr -s ' \\n' '\\n\\n'" not in text and "tr -s ' ' '\\n'" in text


@pytest.mark.parametrize("body,rc", [(b"requests==2.0.0 \\\n    --hash=sha256:" + b"a" * 64 + b"\n", 0),
                                     (b"requests==2.0.0\xc2\xa0\n", 3), (b"requests==2.0.0\r\n", 3)])
def test_req_check_still_reads_every_byte(tmp_path, body, rc):
    p = tmp_path / "r.txt"
    p.write_bytes(body)
    r = subprocess.run(["bash", str(HARNESS / "bin" / "req-check.sh"), str(p)], capture_output=True, text=True)
    assert r.returncode == rc, r.stdout + r.stderr


# ---------------------------------------------------------------- FIX11-4: one upgrade list


def _items(lines: list[str]) -> list[str]:
    items: list[str] = []
    for ln in lines:
        if re.match(r"^\d+\. ", ln):
            items.append(ln)
        elif items and (ln.startswith("   ") or not ln.strip()):
            items[-1] += " " + ln
        elif items:
            break
    # The link targets differ (the USING page and an anchor in the CHANGELOG, the anchor alone in USING); the words must not.
    return [re.sub(r"\s+", " ", re.sub(r"\]\([^)]*\)", "]", i)).strip() for i in items]


def _changelog_list() -> list[str]:
    text = (HARNESS / "CHANGELOG.md").read_text(encoding="utf-8")
    sec = text.split("## 4.0.0-beta.5", 1)[1].split("\n## ", 1)[0]
    body = sec.split("### Upgrading from 4.0.0-beta.4\n", 1)[1]
    return _items(body.strip("\n").splitlines())


def _using_list() -> list[str]:
    text = (HARNESS / "docs" / "USING.md").read_text(encoding="utf-8")
    body = text.split("**Upgrading from 4.0.0-beta.4 to 4.0.0-beta.5**", 1)[1].split("\n", 1)[1]
    return _items(body.strip("\n").splitlines())


def test_the_beta5_upgrade_list_is_the_same_in_the_changelog_and_using():
    cl, us = _changelog_list(), _using_list()
    assert len(cl) == 18 and cl == us   # 14: before the first apply (pin check policy, unicode-report); 15: code owners and the required checks (B5E, FR12-3, B5A); 16: the App (B5E); 17: CodeQL JavaScript (SI-off PR-4). beta.6 (review b5 C-S2) merged the old 15 and 18 into 15.


def test_the_beta5_upgrade_list_says_what_the_round11_review_found():
    steps = " ".join(_changelog_list())
    assert "scan-prep --dir ../../../APP --scope-all" in steps and "PR-02, PR-02-HX and PR-05" in steps
    assert "HARNESS_REPO_ROOT=../../../APP" in steps and "PYTHONPATH=harness/lib" not in steps
    assert "install-hooks.sh --target ../APP" in steps and "no output means nothing to do" in steps
    assert "Issues tables" in steps and "estate-dashboard --replace" in steps
    assert "steps `github-dashboards` and `estate-dashboard`" not in steps
    # The locked patterns the step names are the ones a product repo's block shows.
    product = [p for p in agentpaths.LOCKED_PATTERNS if not p.startswith("harness/")]
    for p in ("**/.gitattributes", "**/.dockerignore", "**/estate.yml", "**/.git/**"):
        assert p in product
    assert "coverage-exclusions" not in steps and "shellscan.py" not in steps


def test_the_scan_prep_command_of_step_1_changes_nothing_in_the_repo(tmp_path):
    repo = tmp_path / "APP"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
    git("init", "-q")
    (repo / "a.cs").write_text("class A {}\n")
    (repo / "old.sql").write_bytes("select 1\n".encode("utf-16"))
    (repo / "bad.json").write_bytes(b"{\0\0\1\2}")
    git("add", ".")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "i")
    t = tmp_path / "t"
    p = subprocess.run([sys.executable, "-m", "harnesslib", "scan-prep", "--dir", str(repo), "--scope-all",
                        "--copies-out", str(t / "copies"), "--attributes-out", str(t / "attrs"), "--manifest", str(t / "prep.json")],
                       cwd=HARNESS / "lib", capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PYTHONPATH": str(HARNESS / "lib")})
    assert p.returncode == 0, p.stderr
    assert "old.sql is utf-16-le: scanned as UTF-8" in p.stdout and "file not scannable::bad.json" in p.stdout
    assert git("status", "--porcelain").stdout == "" and not (repo / ".git" / "info" / "attributes").exists()


# ---------------------------------------------------------------- FIX11-5: the Full security scan


def _manifest(tmp_path: Path, **kw) -> Path:
    m = {"version": 1, "attributes_neutralised": True, "transcoded": [], "unreadable": [], "blocking_unreadable": [],
         "too_large": [], "range": None, "encoded": {}, "copies": ""}
    m.update(kw)
    p = tmp_path / "prep.json"
    p.write_text(json.dumps(m))
    return p


def _gl(tmp_path: Path, name: str, findings: list[dict]) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(findings))
    return p


def _secrets(tmp_path: Path, history=(), head=(), found=(), **manifest) -> tuple[int, dict]:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    out = tmp_path / "secrets.json"
    ns = argparse.Namespace(history=str(_gl(tmp_path, "h.json", list(history))), head=str(_gl(tmp_path, "d.json", list(head))),
                            repo=str(repo), baseline=None, out=str(out), prep=str(_manifest(tmp_path, **manifest)),
                            encoded=str(_gl(tmp_path, "e.json", list(found))))
    rc = F.cmd_secrets(ns)
    return rc, json.loads(out.read_text())


def _leak(file: str, commit: str = "") -> dict:
    return {"RuleID": "github-pat", "Description": "GitHub token", "Secret": TOKEN, "Match": TOKEN, "StartLine": 3,
            "File": file, "Commit": commit, "Fingerprint": f"{commit}:{file}:github-pat:3" if commit else ""}


TREE = {"tree/deploy/site.publishsettings": {"path": "deploy/site.publishsettings", "commit": "", "encoding": "utf-16-le"}}
BLOB = {"0123456789abcdef/deploy/site.publishsettings": {"path": "deploy/site.publishsettings", "commit": "c" * 40,
                                                         "encoding": "utf-16-le"}}


def test_a_secret_only_in_a_tree_copy_is_in_the_current_code(tmp_path):
    rc, data = _secrets(tmp_path, found=[_leak("/encoded/tree/deploy/site.publishsettings")], encoded=TREE)
    g = data["groups"]
    assert rc == 0 and len(g) == 1
    assert g[0]["in_head"] and g[0]["action"] == F.ROTATE_NOW and g[0]["severity"] == "critical"
    assert g[0]["head_locations"] == ["deploy/site.publishsettings:3"]
    assert "1 still in current code" in F.headline(data, [], [])


def test_a_tree_copy_and_a_blob_copy_of_one_secret_keep_the_first_commit(tmp_path):
    enc = [_leak("/encoded/tree/deploy/site.publishsettings"), _leak("/encoded/0123456789abcdef/deploy/site.publishsettings")]
    rc, data = _secrets(tmp_path, found=enc, encoded={**TREE, **BLOB})
    g = data["groups"]
    assert rc == 0 and len(g) == 1 and g[0]["in_head"] and g[0]["first_commit"] == "c" * 7
    assert not g[0]["id"].startswith("/encoded/")


def test_a_blob_copy_alone_stays_history(tmp_path):
    rc, data = _secrets(tmp_path, found=[_leak("/encoded/0123456789abcdef/deploy/site.publishsettings")], encoded=BLOB)
    assert [g["in_head"] for g in data["groups"]] == [False]


def _scan_args(tmp_path: Path, secrets: dict) -> list[str]:
    res, fnd, raw = tmp_path / "results", tmp_path / "findings", tmp_path / "raw"
    from harnesslib import result
    for c in F.EXPECTED:
        if c not in F.CENTRAL_ONLY:
            result.start(res, c)
            result.finish(res, c, "PASS", "ok", 1, 1)
    raw.mkdir(exist_ok=True)
    s = tmp_path / "secrets.json"
    s.write_text(json.dumps(secrets))
    return ["report", "--results", str(res), "--findings", str(fnd), "--raw", str(raw), "--secrets", str(s),
            "--out", str(tmp_path / "out")]


def test_a_binary_too_large_to_scan_fails_the_full_scan_and_is_named(tmp_path, monkeypatch, capsys):
    rc, data = _secrets(tmp_path, too_large=["db/backup.bak"], blocking_unreadable=["src/Bad.cs"])
    assert rc == 0 and data["too_large"] == ["db/backup.bak"] and data["not_scannable"] == ["src/Bad.cs"]
    head = F.headline(data, [], F.scan_failures(data, {}))
    assert "1 file(s) no scanner can read" in head and "too large" not in head.split("could not run")[0]
    assert "1 scan could not run (secrets in large binaries)" in head
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    args = _scan_args(tmp_path, data)
    assert F.main(args) == 1
    report = (tmp_path / "out" / "report.md").read_text()
    notchecked = report.split("### Not checked", 1)[1]
    assert "**secrets in large binaries** could not run" in notchecked and "db/backup.bak" in notchecked
    assert "Git LFS" in notchecked
    data["too_large"] = []
    (tmp_path / "again").mkdir()
    assert F.main(_scan_args(tmp_path / "again", data)) == 0
    capsys.readouterr()


# ---------------------------------------------------------------- FIX11-6: the selftest job's Gitleaks and its limit


def _gate() -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text(encoding="utf-8"))


def test_the_selftest_job_pulls_gitleaks_from_the_mirror_and_hands_it_to_the_tests():
    assert versions.JOB_IMAGES["selftest"] == ("actionlint", "gitleaks")
    assert versions.JOB_IMAGES["selftest-added"] == ("gitleaks",)
    jobs = _gate()["jobs"]
    # Every step that runs the pull request's tests (selftest and selftest-added): a Docker-marked test that
    # skips fails HX-SELFTEST, so both get the image the job pulled.
    runs = [s["run"] for j in ("selftest", "selftest-added") for s in jobs[j]["steps"]
            if "python -m pytest" in s.get("run", "") and "--collect-only" not in s.get("run", "")]
    assert len(runs) == 2
    for run in runs:
        # After the *_IMAGE variables are dropped, under a name that does not end in _IMAGE.
        assert run.index("grep '_IMAGE$'") < run.index('clean+=("HARNESS_TEST_GITLEAKS_REF=${GITLEAKS_IMAGE:-}")')
    assert not "HARNESS_TEST_GITLEAKS_REF".endswith("_IMAGE")


def test_the_selftest_job_limit_has_headroom():
    assert _gate()["jobs"]["selftest"]["timeout-minutes"] == 40


def test_the_docker_tests_take_the_mirror_only_with_the_pinned_digest(monkeypatch):
    import test_400_fxr10_s as S
    pin = S._gitleaks_pin()
    digest = pin.rsplit("@", 1)[1]
    monkeypatch.setenv("HARNESS_TEST_GITLEAKS_REF", f"ghcr.io/example-owner/harness/scanners/gitleaks:v1@{digest}")
    assert S._gitleaks_image().startswith("ghcr.io/example-owner/")
    monkeypatch.setenv("HARNESS_TEST_GITLEAKS_REF", "ghcr.io/example-owner/x:v1@sha256:" + "0" * 64)
    assert S._gitleaks_image() == pin
    monkeypatch.setenv("HARNESS_TEST_GITLEAKS_REF", "")
    assert S._gitleaks_image() == pin
    src = (HARNESS / "tests" / "test_400_fxr10_s.py").read_text()
    assert '"--pull", "never"' in src and "docker\", \"image\", \"inspect\"" in src


# ---------------------------------------------------------------- FIX11-7: the harness repo's Dockerfile lock


def test_the_guard_copy_of_the_harness_repo_names_is_the_agentpaths_list():
    tree = ast.parse(GUARD.read_text())
    copy = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                and getattr(n.targets[0], "id", "") == "HARNESS_REPO_LOCKED_NAMES")
    assert tuple(copy) == agentpaths.HARNESS_REPO_LOCKED_NAMES


def _harness_shaped(root: Path) -> Path:
    (root / "harness" / "lib" / "harnesslib").mkdir(parents=True)
    (root / "harness" / "VERSION").write_text("4.0.0-beta.5\n")
    return root


def _hook(payload: dict, agent: str = "claude") -> int:
    p = subprocess.run([sys.executable, "-I", str(GUARD), "--agent", agent], input=json.dumps(payload),
                       capture_output=True, text=True, timeout=20)
    return p.returncode


@pytest.mark.parametrize("path", ["fixture-app/Dockerfile", "tools/Dockerfile.dev", "x/CONTAINERFILE"])
def test_the_guard_locks_a_dockerfile_in_the_harness_repo_only(tmp_path, path):
    hx = _harness_shaped(tmp_path / "hx")
    app = tmp_path / "app"
    app.mkdir()
    for root, want in ((hx, 2), (app, 0)):
        assert _hook({"tool_name": "Edit", "cwd": str(root), "tool_input": {"file_path": path}}) == want
        assert _hook({"tool_name": "Bash", "cwd": str(root), "tool_input": {"command": f"echo FROM x > {path}"}}) == want
        assert _hook({"toolName": "edit", "cwd": str(root), "toolArgs": {"path": path}}, agent="copilot") == want
    # A file that only ends in Dockerfile is not one (as agentpaths.locked_by).
    assert _hook({"tool_name": "Edit", "cwd": str(hx), "tool_input": {"file_path": "src/app.Dockerfile"}}) == 0
    assert agentpaths.locked_by(path, harness_repo=True) and not agentpaths.locked_by(path)


def test_the_agent_block_lists_the_dockerfile_lock_in_the_harness_repo_only(tmp_path, monkeypatch):
    for k in ("HARNESS_SETTINGS_DIR", "HARNESS_HOME", "HARNESS_REPO_ROOT"):
        monkeypatch.delenv(k, raising=False)
    block = agentsmd.render(HARNESS, ROOT)
    assert "every file whose name starts with `Dockerfile` or `Containerfile` (any case), in any folder (this repo only)" in block
    app = tmp_path / "app"
    (app / "src").mkdir(parents=True)
    (app / "src" / "App.sln").write_text("")
    (app / ".harness").mkdir()
    (app / ".harness" / "app.yml").write_text("version: 1\nroot: src\nsolution: App.sln\ninfra_dir: none\n")
    product = agentsmd.render(HARNESS, app)
    assert "Dockerfile" not in product and "Containerfile" not in product
    assert agentsmd.stale(HARNESS, ROOT) == []
