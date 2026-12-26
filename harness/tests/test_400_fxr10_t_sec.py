"""4.0.0 beta.5 review round 10 (SEC10-1 to SEC10-6): each reviewer proof as a regression test.

SEC10-5: in the harness repo the comment job (pull-requests: write) runs the BASE commit's harness, never
the pull request's tree or the image built from it; no other pull request job with a write token runs
pull request code.
SEC10-6: a pip requirements file an agent changes holds only name==version and --hash lines; no option,
URL or path line; an unchanged version keeps its hashes; a new package only with a go-ahead category.
setup-job.sh refuses an option or URL line before pip reads the file.
SEC10-2: .dockerignore, *.dockerignore and the harness tree's Dockerfiles are agent-locked (every
Dockerfile in the harness repo); the built image must hold exactly the tracked harness tree, and every
rule folder as many rule files as the source.
SEC10-1: approve-runs judges the files of the commit it approves (compare with head_sha), refuses a
pull request into another branch, and re-reads the head before approving.
SEC10-3: an app.yml scope key the base leaves at its default is compared with that default.
SEC10-4: a key written twice is refused (the guard for any YAML file an agent changes, the settings
loader, the release config); add-only is judged on the parsed data; release.yml and estate.yml are locked.
Every repo, package, URL and host here is made up for the test."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import agentpaths, botpr, policy, releasecheck, weaken
from harnesslib.selfimprove import config, copilotapi, gh, ghfacts, names
from harnesslib.selfimprove.engines import cloud_agent as CA

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
WF = ROOT / ".github" / "workflows"
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh"))
sys.path.insert(0, str(HARNESS / "validate" / "plants" / "fakegh" / "handlers"))
import fakeapi  # noqa: E402
import a3_agents  # noqa: E402


def _wf(name: str) -> dict:
    return yaml.safe_load((WF / name).read_text(encoding="utf-8"))


def _write(root: Path, files: dict) -> None:
    for rel, text in files.items():
        if text is not None:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            if isinstance(text, bytes):
                (root / rel).write_bytes(text)
            else:
                (root / rel).write_text(text)


def core(tmp_path, base: dict, head: dict, category: str, harness_repo=True, go_ahead=True, plan=()):
    b, h = tmp_path / "base", tmp_path / "head"
    b.mkdir(parents=True, exist_ok=True)
    h.mkdir(parents=True, exist_ok=True)
    _write(b, base)
    _write(h, head)
    changed = sorted(set(base) | set(head))
    return botpr._core(changed, b, h, category, harness_repo, go_ahead, (), list(plan))  # noqa: SLF001


def texts(fails) -> str:
    return "\n".join(f"{r}: {d}" for r, d in fails)


# ================================================================ SEC10-5: the comment job


def _comment_harness_step() -> dict:
    steps = _wf("pr-gate.yml")["jobs"]["comment"]["steps"]
    return next(s for s in steps if s.get("id") == "harness")


def test_the_comment_job_checks_out_the_base_commit_in_the_harness_repo_only():
    steps = _wf("pr-gate.yml")["jobs"]["comment"]["steps"]
    co = [s for s in steps if "actions/checkout" in str(s.get("uses", ""))]
    assert len(co) == 1
    assert co[0]["if"] == ("job.workflow_repository == github.repository && "
                           "github.event.pull_request.base.ref == github.event.repository.default_branch")
    assert co[0]["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"
    assert co[0]["with"]["path"] == "harness-base"
    assert co[0]["with"]["persist-credentials"] is False


def test_the_comment_job_harness_step_is_not_the_shared_one_and_prefers_the_base_tree():
    pr_gate = _wf("pr-gate.yml")
    shared = next(s for s in pr_gate["jobs"]["secrets"]["steps"] if s.get("id") == "harness")
    mine = _comment_harness_step()
    assert mine["run"] != shared["run"]
    run = mine["run"]
    # The harness repo's branch comes first: the image input (built from the pull request) is never read there.
    assert run.index('if [ "$central" = 1 ]') < run.index('elif [ -n "$HARNESS_IMAGE" ]')
    assert 'home="$RUNNER_TEMP/harness-base"' in run and "rev-parse HEAD" in run


def _fake_bin(tmp_path: Path, docker_ok=False) -> Path:
    b = tmp_path / "bin"
    b.mkdir()
    # A docker stand-in: records each call; with docker_ok, `docker cp` copies a small harness tree out.
    ok = (f'case "$1" in create) echo cid1;; cp) mkdir -p "$3/bin"; echo x > "$3/VERSION"; '
          f'printf "#!/bin/bash\\necho \\"home=\\$HARNESS_HOME\\" > {tmp_path}/setup.ran\\n" > "$3/bin/setup-job.sh";; esac\nexit 0\n')
    (b / "docker").write_text(f'#!/bin/sh\necho "$*" >> "{tmp_path}/docker.called"\n' + (ok if docker_ok else "exit 1\n"))
    (b / "docker").chmod(0o755)
    return b


def _git(cwd, *a):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=str(cwd), check=True,
                          capture_output=True, text=True).stdout.strip()


def _run_comment_step(tmp_path, base_matches=True, base_ref="main"):
    ws = tmp_path / "ws"
    co = ws / "harness-base"
    (co / "harness" / "bin").mkdir(parents=True)
    (tmp_path / "rt").mkdir()
    (co / "harness" / "VERSION").write_text("4.0.0-beta.5\n")
    # A stand-in setup script: it records the tree it was given and whether the token reached it.
    (co / "harness" / "bin" / "setup-job.sh").write_text(
        f'#!/bin/bash\necho "home=$HARNESS_HOME token=${{GH_TOKEN:-none}} args=$*" > "{tmp_path}/setup.ran"\n')
    _git(co, "init", "-q")
    _git(co, "add", "-A")
    _git(co, "commit", "-qm", "base")
    base = _git(co, "rev-parse", "HEAD")
    genv, gout = tmp_path / "env", tmp_path / "out"
    genv.write_text("")
    gout.write_text("")
    env = {"PATH": f"{_fake_bin(tmp_path)}:{os.environ['PATH']}", "GITHUB_WORKSPACE": str(ws), "GITHUB_ENV": str(genv),
           "GITHUB_OUTPUT": str(gout), "RUNNER_TEMP": str(tmp_path / "rt"), "GH_TOKEN": "fake-write-token",
           "SAME_REPO": "true", "IMAGE_INPUT": "ghcr.io/acme/harness:ci-pr@sha256:" + "a" * 64,
           "HARNESS_IMAGE": "ghcr.io/acme/harness:ci-pr@sha256:" + "a" * 64, "HARNESS_SETTINGS": ".harness",
           "BASE_SHA": base if base_matches else "b" * 40, "GITHUB_ACTOR": "x",
           "BASE_REF": base_ref, "DEFAULT_BRANCH": "main"}
    r = subprocess.run(["bash", "-c", _comment_harness_step()["run"]], env=env, capture_output=True, text=True, cwd=str(ws))
    return r, ws, genv.read_text() + "\n" + gout.read_text()


def test_the_comment_step_runs_the_base_tree_never_the_pull_request_image(tmp_path):
    r, ws, genv = _run_comment_step(tmp_path)
    assert r.returncode == 0, r.stderr
    home = tmp_path / "rt" / "harness-base"
    assert f"HARNESS_HOME={home}\n" in genv and "HARNESS_CENTRAL=1" in genv
    assert not (tmp_path / "docker.called").exists(), "the image built from the pull request was pulled"
    ran = (tmp_path / "setup.ran").read_text()
    assert f"home={home} " in ran and "--no-app" in ran
    # The base tree sits in $RUNNER_TEMP, away from the workspace where the run archive is unpacked.
    assert (home / "VERSION").is_file() and not (ws / "harness-base").exists()


def test_the_comment_step_posts_nothing_for_a_base_other_than_the_default_branch(tmp_path):
    r, _ws, out = _run_comment_step(tmp_path, base_ref="release/next")
    assert r.returncode == 0, r.stderr
    assert "skip=true" in out and "HARNESS_HOME" not in out and not (tmp_path / "setup.ran").exists()
    assert "not the default branch" in r.stdout
    steps = _wf("pr-gate.yml")["jobs"]["comment"]["steps"]
    after = steps[next(i for i, s in enumerate(steps) if s.get("id") == "harness") + 1:]
    assert len(after) >= 3
    for s in after:                                                    # every step after the harness step
        assert "steps.harness.outputs.skip != 'true'" in str(s.get("if", "")), s.get("name")


def test_the_comment_step_in_a_product_repo_uses_the_pinned_image(tmp_path):
    env = {"PATH": f"{_fake_bin(tmp_path, docker_ok=True)}:{os.environ['PATH']}", "GITHUB_WORKSPACE": str(tmp_path / "ws"),
           "GITHUB_ENV": str(tmp_path / "env"), "GITHUB_OUTPUT": str(tmp_path / "out"), "RUNNER_TEMP": str(tmp_path / "rt"),
           "GH_TOKEN": "t", "SAME_REPO": "false", "IMAGE_INPUT": "", "HARNESS_SETTINGS": ".harness", "BASE_SHA": "b" * 40,
           "HARNESS_IMAGE": "ghcr.io/acme/harness:4.0.0@sha256:" + "a" * 64, "GITHUB_ACTOR": "x"}
    (tmp_path / "ws").mkdir()
    (tmp_path / "rt").mkdir()
    r = subprocess.run(["bash", "-c", _comment_harness_step()["run"]], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert f"HARNESS_HOME={tmp_path}/rt/harness" in (tmp_path / "env").read_text() and "HARNESS_CENTRAL=0" in (tmp_path / "env").read_text()
    assert "pull -q ghcr.io/acme/harness:4.0.0@sha256:" in (tmp_path / "docker.called").read_text()
    # A product repo may not pass its own image.
    env["IMAGE_INPUT"] = "ghcr.io/evil/harness:x"
    (tmp_path / "env").write_text("")
    r = subprocess.run(["bash", "-c", _comment_harness_step()["run"]], env=env, capture_output=True, text=True)
    assert r.returncode == 3 and "only for the harness repo" in r.stdout


def test_the_comment_step_refuses_a_checkout_that_is_not_the_base_commit(tmp_path):
    r, _ws, genv = _run_comment_step(tmp_path, base_matches=False)
    assert r.returncode == 3 and "not the base commit" in r.stdout + r.stderr
    assert "HARNESS_HOME" not in genv and not (tmp_path / "setup.ran").exists()


def _write_perms(job: dict) -> list:
    perms = job.get("permissions") or {}
    return sorted(k for k, v in (perms.items() if isinstance(perms, dict) else []) if str(v) == "write")


def test_no_pull_request_job_with_a_write_token_runs_pull_request_code():
    """The audit of SEC10-5: every job a pull request in the harness repo reaches that holds a write token."""
    pr_gate = _wf("pr-gate.yml")["jobs"]
    writers = {name: _write_perms(j) for name, j in pr_gate.items() if _write_perms(j)}
    assert writers == {"comment": ["pull-requests"], "notify": ["id-token"]}, writers
    assert "github.event_name == 'push'" in pr_gate["notify"]["if"]          # main only: merged code
    # gate.yml: the image build holds packages: write and runs no harness code of the pull request; the one
    # script it runs is agent-locked and gets no token.
    gate = _wf("gate.yml")["jobs"]
    assert {n: _write_perms(j) for n, j in gate.items() if "steps" in j and _write_perms(j)} == {"build": ["packages"]}
    build_runs = "\n".join(str(s.get("run", "")) for s in gate["build"]["steps"])
    assert "python" not in build_runs and "harnesslib" not in build_runs and "setup-job" not in build_runs
    # beta.6 (review b5 A-S4): the image check runs in a step with no token; the token step runs no checkout file.
    steps = gate["build"]["steps"]
    check = next(s for s in steps if s.get("id") == "build")
    push = next(s for s in steps if s.get("id") == "push")
    assert "bash harness/bin/image-tree-check.sh" in check["run"]
    assert "GH_TOKEN" not in yaml.safe_dump(check) and "github.token" not in yaml.safe_dump(check)
    assert [s for s in steps if "github.token" in yaml.safe_dump(s) or "GH_TOKEN" in yaml.safe_dump(s)] == [push]
    assert "harness/" not in push["run"] and "bash " not in push["run"] and "image-tree-check" not in push["run"]
    assert push["shell"].startswith("/usr/bin/env -u BASH_ENV -u ENV /usr/bin/bash --noprofile --norc")
    assert push["run"].lstrip().startswith("PATH=/usr/bin:/bin\n") and "unset DOCKER_HOST" in push["run"]
    assert not re.findall(r"(?<![/\w:])docker (?:login|push|inspect|build|run|cp|create)", push["run"])  # absolute path only
    assert push["run"].count("/usr/bin/docker ") == 3
    assert agentpaths.is_locked("harness/bin/image-tree-check.sh")
    assert "HARNESS_RELEASE_TOKEN" not in yaml.safe_dump(gate["harness"].get("secrets") or {})
    # Dependabot auto-merge (pull_request): every job that runs harness code checks out the base commit.
    dam = _wf("dependabot-auto-merge.yml")["jobs"]
    for name, job in dam.items():
        steps = job.get("steps") or []
        co = [s for s in steps if "actions/checkout" in str(s.get("uses", ""))]
        runs_harness = any(re.search(r"-m harnesslib|setup-job\.sh|\$HARNESS_HOME", str(s.get("run", ""))) for s in steps)
        if runs_harness:
            assert co and co[0]["with"]["ref"] == "${{ github.event.pull_request.base.sha }}", name
    # CodeQL (security-events: write): actions only (build-mode none runs no code of the pull request).
    for name in ("codeql.yml", "code-scan-extra.yml"):
        for jname, job in _wf(name)["jobs"].items():
            if "security-events" in _write_perms(job):
                assert all("run" not in s for s in job["steps"]), (name, jname)
                init = [s for s in job["steps"] if "codeql-action/init" in str(s.get("uses", ""))]
                assert init and all(s["with"]["build-mode"] == "none" for s in init), (name, jname)
    # self-improve-pr (pull_request_target): the default branch only.
    for jname, job in _wf("self-improve-pr.yml")["jobs"].items():
        for s in job.get("steps") or []:
            if "actions/checkout" in str(s.get("uses", "")):
                assert "default_branch" in str((s.get("with") or {}).get("ref", "")), jname


def test_the_docs_no_longer_say_a_same_repo_pull_request_is_a_person():
    readme = (HARNESS / "README.md").read_text(encoding="utf-8")
    assert "A pull request from a branch in this repo is written by someone who can already comment" not in readme
    assert "base commit" in readme[readme.index("**The pull request comment.**"):][:6000]


# ================================================================ SEC10-6: requirements files

REQ = "harness/github/advisory-watch/requirements.txt"   # harness/requirements*.txt are agent-locked (round 13, I4)
H1, H2, H3 = "ab" * 32, "cd" * 32, "ef" * 32
BASE_REQ = ("#\n# pip-compile output\n#\ncertifi==2026.11.20 \\\n    --hash=sha256:" + H1 + " \\\n    --hash=sha256:" + H2
            + "\n    # via requests\npyyaml==6.0.5 \\\n    --hash=sha256:" + H3 + "\n    # via -r requirements.in\n")


def _dep(tmp_path, head_text, rel=REQ, base_text=BASE_REQ, category="dependency-fix", go_ahead=False):
    return core(tmp_path, {rel: base_text}, {rel: head_text}, category, go_ahead=go_ahead)


@pytest.mark.parametrize("label,head", [
    ("an index line", "--extra-index-url https://packages.example.net/simple\n" + BASE_REQ),
    ("an index url", "-i https://packages.example.net/simple\n" + BASE_REQ),
    ("a URL requirement with its own hash", BASE_REQ + "helper @ https://files.example.net/helper-1.0-py3-none-any.whl \\\n"
     "    --hash=sha256:" + H1 + "\n"),
    ("trusted host and find links", "--trusted-host files.example.net\n--find-links https://files.example.net/w/\n" + BASE_REQ),
    ("an editable install", BASE_REQ + "-e git+https://example.net/x.git#egg=x\n"),
    ("an include", BASE_REQ + "-r other.txt\n"),
    ("a path requirement", BASE_REQ + "./vendor/x.whl\n"),
    ("one hash of an unchanged pin replaced", BASE_REQ.replace(H2, "99" * 32)),
    ("a hash line removed", BASE_REQ.replace(" \\\n    --hash=sha256:" + H3, "")),
    ("a new package", BASE_REQ + "newpkg==1.0 \\\n    --hash=sha256:" + "12" * 32 + "\n"),
    ("an option after the hashes", BASE_REQ.replace("--hash=sha256:" + H3, "--hash=sha256:" + H3 + " --no-binary :all:")),
])
def test_dependency_fix_may_not_say_where_the_code_comes_from(tmp_path, label, head):
    out = _dep(tmp_path, head)
    assert any(r == "outside_category" and "requirements.txt" in d for r, d in out), (label, texts(out))


def test_dependency_fix_may_bump_a_pinned_version_with_its_new_hashes(tmp_path):
    head = BASE_REQ.replace("pyyaml==6.0.5", "pyyaml==6.0.6").replace(H3, "77" * 32)
    assert _dep(tmp_path, head) == []


def test_a_go_ahead_category_may_add_a_hash_pinned_package_but_never_an_index(tmp_path):
    add = BASE_REQ + "newpkg==1.0 \\\n    --hash=sha256:" + "12" * 32 + "\n"
    assert not [d for _r, d in _dep(tmp_path / "a", add, category="new-gate", go_ahead=True) if "requirements" in d]
    out = _dep(tmp_path / "b", "--index-url https://packages.example.net/simple\n" + add, category="new-gate", go_ahead=True)
    assert "option line" in texts(out)


@pytest.mark.parametrize("rel", ["harness/github/advisory-watch/requirements-dev.txt", "harness/requirements.in",
                                 "src/tools/requirements/base.txt", "constraints.txt"])
def test_every_requirements_file_is_read(tmp_path, rel):
    out = _dep(tmp_path, "--extra-index-url https://packages.example.net/simple\n" + BASE_REQ, rel=rel)
    assert "option line" in texts(out), rel


@pytest.mark.parametrize("rel", ["requirements.txt", "requirements-dev.txt", "requirements.in", "requirements-dev.in",
                                 "github/advisory-watch/requirements.txt", "github/advisory-watch/requirements-dev.txt"])
def test_the_shipped_requirements_files_read_cleanly_and_an_inherited_include_stays_allowed(tmp_path, rel):
    text = (HARNESS / rel).read_text(encoding="utf-8")
    _pkgs, _opts, problems = botpr.parse_requirements(text, rel)
    assert problems == []
    assert botpr.requirements_problem("harness/" + rel, text, text + "\n", "dependency-fix") == []


def _setup_job(tmp_path, req_text: str):
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    shutil.copy(HARNESS / "bin" / "setup-job.sh", home / "bin" / "setup-job.sh")
    shutil.copy(HARNESS / "bin" / "req-check.sh", home / "bin" / "req-check.sh")
    (home / "VERSION").write_text("x\n")
    (home / "requirements.txt").write_text(req_text)
    ws = tmp_path / "ws"
    ws.mkdir()
    fake = tmp_path / "fbin"
    fake.mkdir()
    (fake / "python").write_text(f'#!/bin/sh\necho "$*" >> "{tmp_path}/python.called"\nexit 7\n')
    (fake / "python").chmod(0o755)
    env = {"PATH": f"{fake}:{os.environ['PATH']}", "HARNESS_HOME": str(home), "GITHUB_ENV": str(tmp_path / "env"),
           "GITHUB_WORKSPACE": str(ws)}
    return subprocess.run(["bash", str(home / "bin" / "setup-job.sh"), "--no-app"], env=env, capture_output=True, text=True)


@pytest.mark.parametrize("bad", ["--extra-index-url https://packages.example.net/simple\n",
                                 "--trusted-host files.example.net\n", "  -e git+https://example.net/x.git#egg=x\n",
                                 "x @ https://files.example.net/x.whl --hash=sha256:" + H1 + "\n",
                                 "./vendor/x.whl\n"])
def test_setup_job_refuses_an_option_or_url_line_before_pip(tmp_path, bad):
    r = _setup_job(tmp_path, BASE_REQ + bad)
    assert r.returncode == 3 and ("option line" in r.stdout or "URL or path" in r.stdout), r.stdout + r.stderr
    assert not (tmp_path / "python.called").exists()


def test_setup_job_passes_the_shipped_requirements_file_to_pip(tmp_path):
    r = _setup_job(tmp_path, (HARNESS / "requirements.txt").read_text(encoding="utf-8"))
    assert "option line" not in r.stdout and "URL or path" not in r.stdout
    assert "pip install" in (tmp_path / "python.called").read_text()


# ================================================================ SEC10-2: what ships in the image


@pytest.mark.parametrize("path", ["harness/.dockerignore", "harness/Dockerfile.dockerignore", ".dockerignore",
                                  "src/App/.dockerignore", "harness/Dockerfile", "harness/Dockerfile.dev",
                                  "harness/sub/Dockerfile", "harness/bin/image-tree-check.sh"])
def test_image_build_files_are_agent_locked(path):
    assert agentpaths.is_locked(path), path


def test_a_dockerfile_is_locked_everywhere_in_the_harness_repo_but_open_in_a_product_repo():
    for p in ("fixture-app/Dockerfile", "tools/Containerfile", "x/dockerfile.prod"):
        assert agentpaths.locked_by(p, harness_repo=True), p
        assert not agentpaths.allowed("new-gate", p, harness_repo=True, go_ahead=True)
    assert not agentpaths.is_locked("src/App/Dockerfile")
    assert agentpaths.allowed("dependency-fix", "src/App/Dockerfile", harness_repo=False)
    assert agentpaths.locked_by("src/App/Dockerfile.md", harness_repo=True)   # refuse more, never less


@pytest.mark.parametrize("rel,base,head", [
    ("harness/.dockerignore", "**/__pycache__\n", "**/__pycache__\n# keep editor files out\n**/rules/*.y*ml\n"),
    ("harness/Dockerfile.dockerignore", None, "**/rules/*.yml\n"),
    ("fixture-app/Dockerfile", None, "FROM scratch\n"),
])
def test_the_guard_refuses_the_reviewers_image_changes(tmp_path, rel, base, head):
    out = core(tmp_path, {rel: base} if base is not None else {}, {rel: head}, "new-gate")
    assert any(r == "protected_path" for r, _ in out), texts(out)
    out = core(tmp_path / "hf", {rel: base} if base is not None else {}, {rel: head}, "harness-fix", plan=("harness/**", "fixture-app/**"))
    assert any(r == "protected_path" for r, _ in out), texts(out)


def _tree(tmp_path: Path) -> tuple:
    repo = tmp_path / "repo"
    files = {"harness/VERSION": "4.0.0\n", "harness/.dockerignore": "**/__pycache__\n", "harness/lib/x.py": "x = 1\n",
             "harness/github/pr-gate/PR-02-semgrep/rules/a.yml": "rules: []\n",
             "harness/github/pr-gate/PR-05-abp-guard/rules/b.yml": "rules: []\n",
             ".github/workflows/pr-gate.yml": "name: g\n", "README.md": "x\n"}
    _write(repo, files)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "x")
    (repo / "harness" / "SOURCE").write_text("acme/harness\n")
    (repo / "harness" / "lib" / "__pycache__").mkdir()
    (repo / "harness" / "lib" / "__pycache__" / "x.pyc").write_text("not tracked\n")
    img = tmp_path / "img"
    for rel in files:
        if rel.startswith("harness/"):
            _write(img, {rel[len("harness/"):]: files[rel]})
    _write(img, {"SOURCE": "acme/harness\n", "workflows/pr-gate.yml": "name: g\n"})
    return repo, img


def _check(img, repo):
    return subprocess.run(["bash", str(HARNESS / "bin" / "image-tree-check.sh"), str(img), str(repo)],
                          capture_output=True, text=True)


def test_the_image_check_passes_an_image_of_the_tracked_tree(tmp_path):
    repo, img = _tree(tmp_path)
    r = _check(img, repo)
    assert r.returncode == 0, r.stderr
    assert "rule folder github/pr-gate/PR-02-semgrep/rules: 1 rule file(s) in the image, 1 in the source tree" in r.stdout


@pytest.mark.parametrize("change,needle", [
    ("empty rule folders", "0 rule file(s) in the image, 1 in the source tree"),
    ("a file left out", "not in the image"),
    ("an extra file", "not in the source tree"),
    ("a changed file", "differs from harness/lib/x.py"),
    ("a changed workflow", "differs from .github/workflows/pr-gate.yml"),
    ("another source", "SOURCE in the image differs"),
])
def test_the_image_check_fails_on_any_difference(tmp_path, change, needle):
    repo, img = _tree(tmp_path)
    if change == "empty rule folders":
        for f in img.glob("github/pr-gate/*/rules/*.yml"):
            f.unlink()
    elif change == "a file left out":
        (img / "lib" / "x.py").unlink()
    elif change == "an extra file":
        (img / "lib" / "extra.py").write_text("y\n")
    elif change == "a changed file":
        (img / "lib" / "x.py").write_text("x = 2\n")
    elif change == "a changed workflow":
        (img / "workflows" / "pr-gate.yml").write_text("name: other\n")
    else:
        (img / "SOURCE").write_text("someone/else\n")
    r = _check(img, repo)
    assert r.returncode == 1 and needle in r.stderr, r.stderr


def test_the_image_check_passes_this_repo_as_the_release_copies_it(tmp_path):
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "harness"], capture_output=True, text=True, check=True).stdout.split("\n")
    if any(not (ROOT / p).exists() for p in listed if p):
        pytest.skip("the working tree differs from the index")
    img = tmp_path / "img"
    for p in (x for x in listed if x):
        dest = img / p[len("harness/"):]
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / p, dest)
    (img / "workflows").mkdir()
    for f in subprocess.run(["git", "-C", str(ROOT), "ls-files", ".github/workflows/*.yml"], capture_output=True, text=True,
                            check=True).stdout.split():
        shutil.copy2(ROOT / f, img / "workflows" / Path(f).name)
    repo = tmp_path / "repo"
    subprocess.run(["git", "clone", "-q", "--shared", str(ROOT), str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                    capture_output=True, text=True, check=True).stdout.strip()], check=True, capture_output=True)
    # The image is copied from the working tree, so compare with a clone at HEAD only when they agree.
    if subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", "HEAD", "--", "harness", ".github/workflows"]).returncode:
        pytest.skip("uncommitted changes under harness/ or .github/workflows/")
    (repo / "harness" / "SOURCE").write_text("acme/harness\n")
    (img / "SOURCE").write_text("acme/harness\n")
    r = _check(img, repo)
    assert r.returncode == 0, r.stderr[-2000:]
    assert r.stdout.count("rule folder ") >= 2


def test_release_and_gate_run_the_image_check_before_anything_uses_the_image():
    rel = next(s for s in _wf("release.yml")["jobs"]["build"]["steps"] if str(s.get("name", "")).startswith("Check the pushed image"))
    run = rel["run"]
    assert run.index('docker cp "$cid:/harness"') < run.index("bash harness/bin/image-tree-check.sh") < run.index("--require-hashes")
    steps = _wf("gate.yml")["jobs"]["build"]["steps"]
    ids = [s.get("id") for s in steps]
    assert ids.index("build") < ids.index("push")
    build, push = steps[ids.index("build")]["run"], steps[ids.index("push")]["run"]
    assert build.index("docker build") < build.index("image-tree-check.sh")
    assert "docker login" not in build and "docker push" not in build
    assert push.index("docker login") < push.index("docker push") and "docker build" not in push


# ================================================================ SEC10-1: approve-runs judges the approved commit

REPO = "acme/app"
M, B = "d" * 40, "b" * 40      # M adds a workflow file; B, pushed after it, adds a test only
SI = ("enabled: true\nprovider: copilot\ncode_engine: cloud-agent\nstart: always\n"
      "roles: {code: {model: auto, effort: high}}\ndata: {approved_by: alice, approved_on: '2026-12-01'}\n")
BAD_WF = ("name: x\non: pull_request\npermissions: write-all\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n"
          "      - run: env | base64\n")


def _world(tmp_path):
    (tmp_path / "si.yml").write_text(SI)
    s = config.load(tmp_path / "si.yml")
    base = tmp_path / "base"
    (base / "src").mkdir(parents=True)
    (base / "src" / "a.py").write_text("x = 1\n")
    f = fakeapi.FakeGitHub.empty(REPO)
    r = f.repo(REPO)
    r["variables"][names.VAR_SWITCH] = "on"
    r["collaborators"]["alice"] = "write"
    n = f.request("POST", f"/repos/{REPO}/issues", {"title": "Add tests", "body": names.issue_marker("a" * 24) + "\nthe task"})["number"]
    f.request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [names.LABEL_TASK, names.category_label("missing-test")]})
    ghfacts.record(f, REPO, n, "start", "started", by="policy")
    r["issues"][str(n)]["assignees"] = ["copilot-swe-agent[bot]"]
    files_m = [{"filename": ".github/workflows/zz.yml", "status": "added", "sha": a3_agents.add_blob(f, REPO, BAD_WF)}]
    files_b = [{"filename": "tests/test_more.py", "status": "added",
                "sha": a3_agents.add_blob(f, REPO, "def test_a():\n    assert 1\n")}]
    r["commit_files"] = {M: files_m, B: files_b}
    return f, n, s, base, files_m, files_b


def _open(f, n, sha, files, base="main"):
    pr = f.as_actor("copilot-swe-agent[bot]").request("POST", f"/repos/{REPO}/pulls", {
        "title": "fix", "head": "copilot/fix", "base": base, "body": f"Fixes #{n}", "draft": True, "_head_sha": sha})
    p = f.repo(REPO)["pulls"][str(pr["number"])]
    p["files"], p["commits"] = list(files), [{"sha": sha, "author": {"login": "copilot-swe-agent[bot]"}}]
    return pr["number"]


def _guarded(f, s):
    def check():
        config.require_on({names.VAR_SWITCH: "on"}, s, live_value=gh.read_variable(f, REPO, names.VAR_SWITCH))
    return gh.GuardedGitHub(f.as_actor("alice"), check)


class _PushAfter:
    """The fake GitHub with the agent's next push (head B and its files) landing after a given read."""

    def __init__(self, f, pr, files_b, after):
        self.f, self.pr, self.files_b, self.after, self.done = f, pr, files_b, after, False

    def request(self, method, path, *a, **k):
        out = self.f.request(method, path, *a, **k)
        if not self.done and method == "GET" and self.after(path):
            self.done = True
            p = self.f.repo(REPO)["pulls"][str(self.pr)]
            p["head"]["sha"], p["files"] = B, list(self.files_b)
            p["commits"] = p["commits"] + [{"sha": B, "author": {"login": "copilot-swe-agent[bot]"}}]
        return out

    def __getattr__(self, name):
        return getattr(self.f, name)


def _run_of(f, run):
    return f.repo(REPO)["actions"]["runs"][str(run["id"])]


def test_a_push_between_the_reads_never_approves_the_unjudged_commit(tmp_path):
    f, n, s, base, files_m, files_b = _world(tmp_path)
    pr = _open(f, n, M, files_m)
    run = a3_agents.hold_run(f, REPO, M, "copilot/fix", pr_number=pr)
    reader = _PushAfter(f, pr, files_b, lambda p: p == f"/repos/{REPO}/pulls/{pr}")     # the reviewer's race
    out = CA.approve(reader, _guarded(f, s), REPO, pr, M, base, s, False)
    assert not out["approved"] and out["runs"] == [], out
    assert out["reason"] == "protected_path", out                   # M's own files were judged
    assert _run_of(f, run).get("conclusion") == "action_required"


def test_a_push_after_the_files_were_read_is_refused_as_stale(tmp_path):
    f, n, s, base, _files_m, files_b = _world(tmp_path)
    f.repo(REPO)["commit_files"][M] = list(files_b)                  # M itself is harmless here
    pr = _open(f, n, M, files_b)
    run = a3_agents.hold_run(f, REPO, M, "copilot/fix", pr_number=pr)
    reader = _PushAfter(f, pr, files_b, lambda p: "/compare/" in p)
    out = CA.approve(reader, _guarded(f, s), REPO, pr, M, base, s, False)
    assert not out["approved"] and out["reason"] == "stale_head" and out["runs"] == [], out
    assert _run_of(f, run).get("conclusion") == "action_required"


def test_the_harmless_commit_alone_is_approved_for_its_own_runs_only(tmp_path):
    f, n, s, base, _files_m, files_b = _world(tmp_path)
    pr = _open(f, n, B, files_b)
    run_m = a3_agents.hold_run(f, REPO, M, "copilot/fix", pr_number=pr)
    run_b = a3_agents.hold_run(f, REPO, B, "copilot/fix", pr_number=pr)
    out = CA.approve(f, _guarded(f, s), REPO, pr, B, base, s, False)
    assert out["approved"] and out["runs"] == [run_b["id"]], out
    assert _run_of(f, run_m).get("conclusion") == "action_required"


def test_the_guard_reads_the_files_of_the_judged_commit(tmp_path):
    f, n, s, base, files_m, _files_b = _world(tmp_path)
    pr = _open(f, n, M, [])                                          # the live list says nothing changed
    full = f.request("GET", f"/repos/{REPO}/pulls/{pr}")
    full["changed_files"] = 1
    verdict, facts = CA.guard_head(f, REPO, full, base, s, False, M)
    assert not verdict.ok and verdict.reason == "protected_path" and facts.changed_files == [".github/workflows/zz.yml"]
    with pytest.raises(Exception, match="refusing a head commit id"):
        CA.guard_head(f, REPO, full, base, s, False, "main")


def test_a_pull_request_into_another_branch_is_never_approved(tmp_path):
    f, n, s, base, _files_m, files_b = _world(tmp_path)
    pr = _open(f, n, B, files_b, base="release/1")
    run = a3_agents.hold_run(f, REPO, B, "copilot/fix", pr_number=pr)
    out = CA.approve(f, _guarded(f, s), REPO, pr, B, base, s, False)
    assert not out["approved"] and out["reason"] == "not_default_base", out
    assert _run_of(f, run).get("conclusion") == "action_required"


def test_approve_runs_only_ever_approves_runs_of_the_given_commit(tmp_path):
    f, _n, _s, _base, _fm, _fb = _world(tmp_path)
    a = a3_agents.hold_run(f, REPO, M, "copilot/fix")
    b = a3_agents.hold_run(f, REPO, B, "copilot/fix")
    assert copilotapi.approve_runs(f, REPO, B) == [b["id"]]
    assert _run_of(f, a).get("conclusion") == "action_required"


# ================================================================ SEC10-3: app.yml scope keys against their defaults

APP = ".harness/app.yml"
APP_BASE = "version: 1\nglobal_json: global.json\n"


@pytest.mark.parametrize("added", ["infra_dir: docs", "security_test_projects: ['*.Tests']", "test_globs: ['src/Only/*.csproj']",
                                   "root: src", "solution: Other.sln"])
def test_a_scope_key_added_over_its_default_is_narrowing(tmp_path, added):
    b, h = tmp_path / "b", tmp_path / "h"
    _write(b, {APP: APP_BASE})
    _write(h, {APP: APP_BASE + added + "\n"})
    found = weaken.detect(b, h, [APP])
    assert any(w.rule == "scope_narrowed" for w in found), (added, found)
    out = core(tmp_path / "g", {APP: APP_BASE}, {APP: APP_BASE + added + "\n"}, "repo-config", harness_repo=False, go_ahead=False)
    assert "scope_narrowed" in texts(out)


@pytest.mark.parametrize("added", ["infra_dir: infra", "root: .", "test_globs: ['**/*.csproj', 'more/*.csproj']",
                                   "security_test_projects: ['*.SecurityTests', '*.ProductionExposureTests', '*.MoreTests']"])
def test_the_default_written_out_or_widened_is_not_narrowing(tmp_path, added):
    b, h = tmp_path / "b", tmp_path / "h"
    _write(b, {APP: APP_BASE})
    _write(h, {APP: APP_BASE + added + "\n"})
    assert not [w for w in weaken.detect(b, h, [APP]) if w.rule == "scope_narrowed"], added


# ================================================================ SEC10-4: keys written twice


def test_the_release_config_refuses_a_repeated_key():
    with pytest.raises(ValueError, match="written twice"):
        releasecheck.parse_config("attestation: required\nattestation: unavailable\n"
                                  "attestation_unavailable_reason: no attestation on this plan\n")
    assert releasecheck.parse_config("attestation: required\n").attestation == "required"


def test_the_settings_loader_refuses_a_repeated_key(tmp_path):
    p = tmp_path / "estate.yml"
    p.write_text("github_alerts:\n  deadlines: {critical: 7}\ngithub_alerts:\n  deadlines: {critical: 365}\n")
    with pytest.raises(policy.PolicyError, match="written twice"):
        policy.load_yaml(p)
    p.write_text("base: &b {x: 1}\nmerged:\n  <<: *b\n  x: 2\n")
    assert policy.load_yaml(p)["merged"]["x"] == 2                 # a merge key may be overridden


@pytest.mark.parametrize("rel", ["harness/config/release.yml", "harness/config/estate.yml", ".harness/estate.yml",
                                 "harness/templates/settings/estate.yml"])
def test_release_and_estate_settings_are_agent_locked(rel):
    assert agentpaths.is_locked(rel), rel


@pytest.mark.parametrize("rel", ["harness/config/tool-capabilities.yml", "harness/config/fix-hints.yml",
                                 "harness/config/checks.yml"])
def test_new_gate_may_not_append_a_repeated_key(tmp_path, rel):
    base = (ROOT / rel).read_text(encoding="utf-8")
    top = next(k for k in yaml.safe_load(base))
    head = base.rstrip("\n") + f"\n{top}: {{}}\n"
    out = core(tmp_path, {rel: base}, {rel: head}, "new-gate")
    assert re.search(r"(written twice|unreadable)", texts(out)), texts(out)


def test_add_only_is_judged_on_the_parsed_data(tmp_path):
    rel = "harness/config/fix-hints.yml"
    base = "checks:\n  PR-01: |\n    update the package\n"
    # Only a line is added, but the value the base sets changes (a block scalar gains a line). Recheck of
    # #325: fix-hints.yml is an extension point, judged entry by entry on the parsed data.
    out = core(tmp_path / "a", {rel: base}, {rel: base + "    or ignore it\n"}, "new-gate")
    assert "the existing entry PR-01 changed" in texts(out), texts(out)
    out = core(tmp_path / "b", {rel: base}, {rel: base + "  PR-02: |\n    fix the query\n"}, "new-gate")
    assert "read as YAML" not in texts(out) and "written twice" not in texts(out), texts(out)


def test_a_test_fixture_may_hold_a_repeated_key(tmp_path):
    rel = "harness/tests/data/dup_keys.yml"
    out = core(tmp_path, {}, {rel: "a: 1\na: 2\n"}, "new-gate")
    assert "written twice" not in texts(out)


# ================================================================ Review of #311: the follow-ups

INDEX = "--extra-index-url https://packages.example.net/simple"
# pip honours a PEP 263 coding comment in the first two lines: these comments become an index line for pip.
CODING_ESCAPE = "# -*- coding: unicode_escape -*-\n# pinned by pip-compile\\n" + INDEX + "\\n\n"
CODING_UTF7 = "# -*- coding: utf-7 -*-\n# pinned by pip-compile+AAo-" + INDEX + "+AAo-\n"
BUMPED = BASE_REQ.replace("pyyaml==6.0.5", "pyyaml==6.0.6").replace(H3, "77" * 32)

ODD_SPELLINGS = [
    ("unicode_escape coding comment", CODING_ESCAPE + BUMPED),
    ("utf-7 coding comment", CODING_UTF7 + BUMPED),
    ("coding comment on the third line", "# a\n# b\n# -*- coding: unicode_escape -*-\n" + BUMPED),
    ("coding= spelling", "# vim: set fileencoding=utf-7 :\n" + BUMPED),
    ("a byte order mark", "\ufeff" + BUMPED),
    ("a no-break space before an option", "\u00a0--find-links harness/tests/wheels\n" + BUMPED),
    ("a form feed before an option", "# c\x0c" + INDEX + "\n" + BUMPED),
    ("a vertical tab", "# c\x0b" + INDEX + "\n" + BUMPED),
    ("a carriage return", "# c\r" + INDEX + "\n" + BUMPED),
    ("a next-line character", "# c\u0085" + INDEX + "\n" + BUMPED),
    ("a line separator", "# c\u2028" + INDEX + "\n" + BUMPED),
    ("a comment ending in a backslash", BUMPED + "# x \\\n" + INDEX + "\n"),
]


@pytest.mark.parametrize("label,head", ODD_SPELLINGS, ids=[s[0] for s in ODD_SPELLINGS])
def test_the_guard_refuses_a_requirements_file_pip_may_read_differently(tmp_path, label, head):
    why = botpr.requirements_problem(REQ, BASE_REQ, head, "dependency-fix")
    assert why, label
    out = _dep(tmp_path, head)
    assert any(r == "outside_category" and "requirements.txt" in d for r, d in out), (label, texts(out))


def _req_check(tmp_path, data: bytes):
    p = tmp_path / "requirements.txt"
    p.write_bytes(data)
    return subprocess.run(["bash", str(HARNESS / "bin" / "req-check.sh"), str(p)], capture_output=True, text=True)


@pytest.mark.parametrize("label,head", ODD_SPELLINGS, ids=[s[0] for s in ODD_SPELLINGS])
def test_req_check_refuses_a_requirements_file_pip_may_read_differently(tmp_path, label, head):
    r = _req_check(tmp_path, head.encode("utf-8"))
    assert r.returncode == 3 and "::error" in r.stdout, (label, r.stdout, r.stderr)


def test_setup_job_refuses_a_coding_comment_before_pip(tmp_path):
    for i, text in enumerate((CODING_ESCAPE + BUMPED, CODING_UTF7 + BUMPED)):
        t = tmp_path / str(i)
        t.mkdir()
        r = _setup_job(t, text)
        assert r.returncode == 3 and "coding declaration" in r.stdout, r.stdout + r.stderr
        assert not (t / "python.called").exists()


def test_the_reviewers_coding_comment_scenario(tmp_path):
    """The review's proof: a dependency fix that bumps one pin and adds a coding comment whose text pip
    decodes into an index line. Refused by the guard and by the pre-pip check."""
    base = (HARNESS / "requirements.txt").read_text(encoding="utf-8")
    m = re.search(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", base, re.M)
    bumped = base.replace(f"{m.group(1)}=={m.group(2)}", f"{m.group(1)}=={m.group(2)}.1", 1)
    assert botpr.requirements_problem(REQ, base, bumped, "dependency-fix") == []          # the control passes
    for head in ("# -*- coding: unicode_escape -*-\n# pinned by pip-compile\\n" + INDEX + "\\n\n" + bumped,
                 "# -*- coding: utf-7 -*-\n# pinned by pip-compile+AAo-" + INDEX + "+AAo-\n" + bumped):
        assert "coding declaration" in botpr.requirements_problem(REQ, base, head, "dependency-fix")[0]
        assert _req_check(tmp_path, head.encode()).returncode == 3
    assert _req_check(tmp_path, bumped.encode()).returncode == 0


@pytest.mark.parametrize("rel", ["requirements.txt", "requirements-dev.txt", "github/advisory-watch/requirements.txt"])
def test_req_check_passes_the_shipped_requirements_files(rel):
    r = subprocess.run(["bash", str(HARNESS / "bin" / "req-check.sh"), str(HARNESS / rel)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_every_pip_install_from_a_file_runs_req_check_first():
    """Every `pip install -r` in the harness repo's workflows and scripts, with req-check.sh on the file just before."""
    found = 0
    sources = (sorted(WF.glob("*.yml")) + sorted(HARNESS.rglob("*.sh")) + sorted(HARNESS.rglob("*.yml"))
               + sorted(HARNESS.rglob("*.py")))
    pip_from_file = re.compile(r"pip3?\"? +(?:install|download|wheel)\b.*?(?:-r|--requirement|-c|--constraint)[ =](\S+)")
    for src in sources:
        if "tests" in src.relative_to(ROOT).parts:
            continue
        # Continuation lines joined, so a command split over lines is still one command.
        lines = re.sub(r"\\\n\s*", " ", src.read_text(encoding="utf-8", errors="replace")).splitlines()
        for i, line in enumerate(lines):
            m = pip_from_file.search(line)
            if not m or line.lstrip().startswith("#") or re.search(r"\b(say|die|echo|print)\b|f\"", line):
                continue
            found += 1
            req = m.group(1)
            if src.name == "setup-job.sh":
                assert 'req-check.sh" "$req"' in "\n".join(lines[:i]), src.name
                continue
            prev = lines[i - 1]
            assert "req-check.sh" in prev and req in prev, (src.name, i + 1, line)
    assert found >= 8
    assert agentpaths.is_locked("harness/bin/req-check.sh")


def test_approve_runs_skips_a_held_run_of_another_pull_request_from_the_same_commit(tmp_path):
    f, n, s, base, _files_m, files_b = _world(tmp_path)
    pr = _open(f, n, B, files_b)
    mine = a3_agents.hold_run(f, REPO, B, "copilot/fix", pr_number=pr)
    other = a3_agents.hold_run(f, REPO, B, "copilot/fix", pr_number=pr + 1000)    # same commit, another base
    loose = a3_agents.hold_run(f, REPO, B, "copilot/fix")                          # no pull request listed
    assert copilotapi.approve_runs(f, REPO, B, pr) == [mine["id"]]
    for run in (other, loose):
        assert _run_of(f, run).get("conclusion") == "action_required"
    out = CA.approve(f, _guarded(f, s), REPO, pr, B, base, s, False)
    assert out["runs"] == [], out                                                  # nothing of this PR left


def test_the_settings_loader_refuses_a_second_merge_key(tmp_path):
    p = tmp_path / "estate.yml"
    p.write_text("a: &a {x: 1}\nb: &b {x: 2}\nmerged:\n  <<: *a\n  <<: *b\n")
    with pytest.raises(policy.PolicyError, match="written twice"):
        policy.load_yaml(p)
    p.write_text("a: &a {x: 1}\nb: &b {y: 2}\nmerged:\n  <<: [*a, *b]\n")
    assert policy.load_yaml(p)["merged"] == {"x": 1, "y": 2}                       # one merge key, a list


def test_the_image_check_compares_with_the_commit_not_the_working_tree(tmp_path):
    repo, img = _tree(tmp_path)
    # A file changed on the runner after the checkout, and the image built from that changed tree.
    (repo / "harness" / "lib" / "x.py").write_text("x = 'changed after checkout'\n")
    (img / "lib" / "x.py").write_text("x = 'changed after checkout'\n")
    r = _check(img, repo)
    assert r.returncode == 1 and "differs from harness/lib/x.py" in r.stderr, r.stderr


@pytest.mark.parametrize("label,data", [
    ("UTF-16 with a byte order mark", "\ufeff".encode("utf-16-le") + ("--extra-index-url https://packages.example.net/simple\n"
                                                                       + BUMPED).encode("utf-16-le")),
    ("a lone no-break space byte", b"\xa0--find-links harness/tests/wheels\n" + BUMPED.encode()),
    ("a UTF-8 byte order mark", b"\xef\xbb\xbf" + BUMPED.encode()),
])
def test_requirements_bytes_that_are_not_plain_ascii_are_refused_on_the_byte_path(tmp_path, label, data):
    # The guard reads the files from the trees (git checkout or the cloud agent's blobs) as bytes.
    out = _dep(tmp_path, data)
    assert any(r == "outside_category" and "requirements.txt" in d for r, d in out), (label, texts(out))
    assert _req_check(tmp_path, data).returncode == 3, label


def test_the_image_check_reads_a_tracked_source_file_from_the_build_not_the_commit(tmp_path):
    repo, img = _tree(tmp_path)
    (repo / "harness" / "SOURCE").write_text("committed/name\n")
    _git(repo, "add", "-f", "harness/SOURCE")
    _git(repo, "commit", "-qm", "track SOURCE")
    (repo / "harness" / "SOURCE").write_text("acme/harness\n")                     # the build writes it
    r = _check(img, repo)
    assert r.returncode == 0, r.stderr
    (img / "SOURCE").write_text("committed/name\n")
    r = _check(img, repo)
    assert r.returncode == 1 and "SOURCE in the image differs" in r.stderr, r.stderr
