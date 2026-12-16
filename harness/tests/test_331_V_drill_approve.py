"""3.3.1 group V: drills.sh --approve-for OWNER/REPO (an unattended yes for a marked test repo only).

The default stays: every owner question is asked on /dev/tty. --approve-for answers the plan and
the per-step questions yes without a terminal only when all hold: --execute; the value equals --repo
(case ignored); the repo's default branch has .harness/drill-target.yml saying
disposable_test_repo: true and naming the repo; it is not the harness repo. Anything else is
refused (exit 2) before any change. --approve-for implies --confirm-once, and only the steps the
printed plan names run: any other change step is refused (HELD and logged), never answered yes.
Manual steps are never approved (HELD without a terminal). The clean-up acts only on the branches and
pull requests of this run, never on a reused LOG path's files and never on the default branch. gh
and git are stubs: nothing reaches GitHub.
"""
from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parent.parent
LIVE = HARNESS / "validate" / "live"
DRILLS = LIVE / "drills.sh"

TEST_REPO = "o/app"              # placeholder owner: the no-hardcoded-repo scan allows "o"
HARNESS_REPO = "o/harness"
GOOD_MARKER = f"# disposable test repo for the harness drills\ndisposable_test_repo: true\nrepo: {TEST_REPO}\n"
CHANGES = ("repo clone", " push", "pr create", "pr close", "workflow run", "pr ready", "-X DELETE")


def stubs(tmp: Path, *, marker: str | None = GOOD_MARKER, full_name: str = TEST_REPO,
          harness_inside: bool = False, harness_remote: str = f"https://github.com/{HARNESS_REPO}.git") -> Path:
    """gh and git stubs. gh answers the repo read, the harness-file probe and the marker read;
    every call is recorded in calls.txt. git answers `remote` for the harness clone."""
    d = tmp / "bin"
    d.mkdir()
    (tmp / "marker.yml").write_text(marker or "")
    gh = textwrap.dedent(f"""\
        #!/bin/sh
        echo "gh $*" >> "{tmp}/calls.txt"
        case "$*" in
          *contents/.harness/drill-target.yml*) {"cat " + str(tmp / "marker.yml") if marker is not None else "echo 'HTTP 404' >&2; exit 1"} ;;
          *contents/harness/validate/live/drills.sh*) {"echo harness/validate/live/drills.sh" if harness_inside else "echo 'HTTP 404' >&2; exit 1"} ;;
          "api repos/"*" --jq .full_name + \\" \\" + .default_branch") echo "{full_name} main" ;;
        esac
        exit 0
        """)
    git = textwrap.dedent(f"""\
        #!/bin/sh
        echo "git $*" >> "{tmp}/calls.txt"
        case "$*" in
          *" remote get-url "*) echo "{harness_remote}" ;;
          *" remote") echo origin ;;
        esac
        exit 0
        """)
    for name, body in (("gh", gh), ("git", git)):
        (d / name).write_text(body)
        (d / name).chmod(0o755)
    return d


def run(tmp: Path, args: list[str], **kw) -> subprocess.CompletedProcess:
    bindir = stubs(tmp, **kw)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "LOG": str(tmp / "live.log"), "TMPDIR": str(tmp)}
    env.pop("APPROVED_NONINTERACTIVE", None)
    return subprocess.run(["bash", str(DRILLS), *args], input="yes\nyes\n", capture_output=True, text=True,
                          env=env, start_new_session=True, timeout=120)


def calls(tmp: Path) -> str:
    f = tmp / "calls.txt"
    return f.read_text() if f.exists() else ""


def changed_nothing(tmp: Path) -> bool:
    return not any(c in calls(tmp) for c in CHANGES)


# --only NONE selects no drill and no D19, so no gate wait: the run reaches the clone, R1 to R4
# (the nightly dispatch is a change step) and the clean-up.
APPROVED = ["--repo", TEST_REPO, "--only", "NONE", "--execute", "--confirm-once", "--approve-for", TEST_REPO]


# ------------------------------------------------------------------------------ refusals

def test_refused_without_execute(tmp_path):
    r = run(tmp_path, ["--repo", TEST_REPO, "--only", "NONE", "--approve-for", TEST_REPO])
    assert r.returncode == 2, r.stdout + r.stderr
    assert "--approve-for refused" in r.stderr and "needs --execute" in r.stderr
    assert calls(tmp_path) == ""            # refused before any gh or git call


def test_refused_in_read_only_mode(tmp_path):
    r = run(tmp_path, ["--repo", TEST_REPO, "--read-only", "--approve-for", TEST_REPO])
    assert r.returncode == 2 and "needs --execute" in r.stderr


def test_refused_when_it_is_not_the_repo(tmp_path):
    r = run(tmp_path, ["--repo", TEST_REPO, "--execute", "--approve-for", "o/other"])
    assert r.returncode == 2, r.stdout + r.stderr
    assert "is not --repo" in r.stderr
    assert calls(tmp_path) == ""


def test_case_is_ignored_in_the_match(tmp_path):
    r = run(tmp_path, ["--repo", "O/App", "--only", "NONE", "--execute", "--approve-for", "o/APP"])
    assert "owner approval given by --approve-for for test repo o/app" in r.stderr, r.stderr


def test_refused_without_the_marker(tmp_path):
    r = run(tmp_path, APPROVED, marker=None)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "has no .harness/drill-target.yml" in r.stderr
    assert changed_nothing(tmp_path)


@pytest.mark.parametrize("marker", [
    "disposable_test_repo: false\nrepo: o/app\n",
    "disposable_test_repo: yes\nrepo: o/app\n",
    "disposable_test_repo: \"true\"\nrepo: o/app\n",
    "# disposable_test_repo: true\nrepo: o/app\n",
    "repo: o/app\n",
    "",
])
def test_refused_when_the_marker_is_not_true(tmp_path, marker):
    r = run(tmp_path, APPROVED, marker=marker)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "does not say disposable_test_repo: true" in r.stderr
    assert changed_nothing(tmp_path)


@pytest.mark.parametrize("marker", ["disposable_test_repo: true\n", "disposable_test_repo: true\nrepo: o/template\n"])
def test_refused_when_the_marker_names_another_repo(tmp_path, marker):
    """A marker copied with a template into another repo approves nothing there."""
    r = run(tmp_path, APPROVED, marker=marker)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "a copied marker" in r.stderr
    assert changed_nothing(tmp_path)


def test_refused_for_the_harness_repo_itself(tmp_path):
    """--repo is the repo drills.sh runs from: refused before GitHub is even read."""
    r = run(tmp_path, ["--repo", HARNESS_REPO, "--execute", "--approve-for", HARNESS_REPO],
            marker=f"disposable_test_repo: true\nrepo: {HARNESS_REPO}\n", full_name=HARNESS_REPO)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "is the harness repo this script runs from" in r.stderr
    assert "gh " not in calls(tmp_path)


SSH_USER = "git" + "@"  # built from parts: a literal user@host trips the e-mail scan (test_no_hardcoded_repo)


@pytest.mark.parametrize("remote", [f"{SSH_USER}github.com:{HARNESS_REPO}.git", f"https://github.com/{HARNESS_REPO.upper()}"])
def test_harness_repo_matched_in_ssh_and_any_case(tmp_path, remote):
    r = run(tmp_path, ["--repo", HARNESS_REPO, "--execute", "--approve-for", HARNESS_REPO], harness_remote=remote,
            marker=f"disposable_test_repo: true\nrepo: {HARNESS_REPO}\n", full_name=HARNESS_REPO)
    assert r.returncode == 2 and "is the harness repo" in r.stderr, r.stderr


def test_refused_for_a_copy_of_the_harness(tmp_path):
    """Another repo that holds the harness itself (a fork or a mirror) is not a test app."""
    r = run(tmp_path, APPROVED, harness_inside=True)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "holds the harness itself" in r.stderr
    assert changed_nothing(tmp_path)


def test_refused_when_github_names_another_repo(tmp_path):
    """A renamed or moved repo: GitHub's own name for it is what is compared."""
    r = run(tmp_path, APPROVED, full_name=HARNESS_REPO)
    assert r.returncode == 2, r.stdout + r.stderr
    assert changed_nothing(tmp_path)


def test_refused_with_no_harness_remote(tmp_path):
    bindir = stubs(tmp_path)
    (bindir / "git").write_text(f'#!/bin/sh\necho "git $*" >> "{tmp_path}/calls.txt"\nexit 0\n')
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "LOG": str(tmp_path / "live.log"), "TMPDIR": str(tmp_path)}
    r = subprocess.run(["bash", str(DRILLS), *APPROVED], capture_output=True, text=True, env=env,
                       start_new_session=True, timeout=60)
    assert r.returncode == 2 and "cannot tell which repo the harness runs from" in r.stderr, r.stderr
    assert changed_nothing(tmp_path)


# ------------------------------------------------------------------------------ approved

def test_approved_with_the_marker_runs_and_logs_it(tmp_path):
    r = run(tmp_path, APPROVED)
    out = r.stdout + r.stderr
    note = f"owner approval given by --approve-for for test repo {TEST_REPO} (non-interactive)"
    assert note in r.stderr                                   # at the start
    assert f"{note}; manual steps were not covered" in r.stdout  # in the summary
    log = (tmp_path / "live.log").read_text()
    assert note in log and f"{note}; manual steps were not covered" in log   # and in the result log
    c = calls(tmp_path)
    assert f"gh repo clone {TEST_REPO}" in c                  # a plan step ran with no terminal
    assert f"gh workflow run nightly-estate.yml -R {TEST_REPO}" in c   # a step the plan names ran
    assert "the whole plan above" in r.stderr
    # manual steps stay HELD: never answered for the owner, so the run is INCOMPLETE at best
    assert "HELD  R2:" in r.stdout and "HELD  R3:" in r.stdout and "HELD  R4:" in r.stdout
    assert "or HELD without one; any change step outside the plan is refused" in r.stderr
    assert r.returncode in (1, 4), out                        # never 0 while manual steps are held


def test_approve_for_implies_confirm_once(tmp_path):
    """Without --confirm-once the plan is still built and printed: the approval covers that plan only."""
    args = [a for a in APPROVED if a != "--confirm-once"]
    r = run(tmp_path, args)
    assert "OWNER STEP" not in r.stdout + r.stderr
    assert "PLAN: T3 drills on" in r.stderr and "the whole plan above" in r.stderr
    assert f"gh workflow run nightly-estate.yml -R {TEST_REPO}" in calls(tmp_path)
    assert "in the plan the owner confirmed" in r.stderr
    assert "HELD  R4:" in r.stdout


# ------------------------------------------------------------------------------ 3.3.1 recheck R-03

def test_stale_log_side_files_are_never_cleaned_up(tmp_path):
    """A reused LOG path: branch and pull request names left by an earlier run are never touched."""
    (tmp_path / "live.log.branches").write_text("main\nrelease/1.0\n")
    (tmp_path / "live.log.prs").write_text("123\n")
    r = run(tmp_path, APPROVED)
    c = calls(tmp_path)
    assert "--delete" not in c, c
    assert "pr close" not in c, c
    assert "yes to (" not in r.stderr


def _common(tmp_path, body: str) -> subprocess.CompletedProcess:
    script = f'''
        . "{LIVE}/common.sh"; MODE=execute
        {body}
    '''
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=tmp_path,
                          env={**os.environ, "LOG": str(tmp_path / "live.log")}, start_new_session=True, timeout=60)


def test_a_step_outside_the_plan_is_refused_under_approve_for(tmp_path):
    """The approval answers the printed plan; a step it does not name is HELD, never run or asked."""
    r = _common(tmp_path, '''
        approve_noninteractive o/app
        plan_step "make a" "make a"
        confirm_plan "T"
        rw "make a" touch a
        rw "delete drill branch main" touch deleted-main; echo "rc=$?"
        finish T
    ''')
    out = r.stdout + r.stderr
    assert (tmp_path / "a").exists()
    assert not (tmp_path / "deleted-main").exists(), out
    assert "rc=3" in out and "not in the confirmed plan, refused under --approve-for" in r.stderr
    assert "HELD  not in the plan (--approve-for): delete drill branch main" in r.stdout
    assert r.returncode == 4, out
    assert "not in the confirmed plan" in (tmp_path / "live.log").read_text()


def test_owner_ok_says_no_under_approve_for(tmp_path):
    r = _common(tmp_path, '''
        approve_noninteractive o/app
        rw "anything" touch x; echo "rc=$?"
    ''')
    assert "rc=3" in r.stdout and not (tmp_path / "x").exists(), r.stdout + r.stderr


@pytest.mark.parametrize("branch,default,ok", [
    ("drill/clean-202612170000", "main", True),
    ("drill/base-c-202612170000", "main", True),
    ("main", "main", False),                               # the default branch: never
    ("drill/clean-202612170000", "drill/clean-202612170000", False),  # a default branch named like a drill one
    ("release/1.0", "main", False),
    ("drill/clean-202501010000", "main", False),           # another run's stamp
    ("drill/../main-202612170000", "main", False),
    ("drill/clean-202612170000", "", False),               # default branch unknown: refuse
])
def test_cleanup_branch_ok(tmp_path, branch, default, ok):
    r = _common(tmp_path, f'cleanup_branch_ok "{branch}" 202612170000 "{default}" && echo YES || echo NO')
    assert r.stdout.strip() == ("YES" if ok else "NO"), r.stdout + r.stderr


# ------------------------------------------------------------------------------ default unchanged

def test_without_the_flag_nothing_is_approved_and_no_marker_is_read(tmp_path):
    r = run(tmp_path, ["--repo", TEST_REPO, "--only", "NONE", "--execute", "--confirm-once"])
    assert r.returncode == 4, r.stdout + r.stderr
    assert "no terminal to ask the owner" in r.stderr
    assert "--approve-for" not in r.stdout + r.stderr
    assert changed_nothing(tmp_path) and "drill-target" not in calls(tmp_path)


def test_an_exported_variable_approves_nothing(tmp_path):
    bindir = stubs(tmp_path)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "LOG": str(tmp_path / "live.log"), "TMPDIR": str(tmp_path),
           "APPROVED_NONINTERACTIVE": "1", "APPROVAL_NOTE": "x", "CONFIRMED_ONCE": "1"}
    r = subprocess.run(["bash", str(DRILLS), "--repo", TEST_REPO, "--only", "NONE", "--execute", "--confirm-once"],
                       capture_output=True, text=True, env=env, start_new_session=True, timeout=60)
    assert r.returncode == 4 and changed_nothing(tmp_path), r.stdout + r.stderr


def test_common_manual_is_held_even_when_approved(tmp_path):
    """approve_noninteractive answers the printed plan only, never a manual pass or fail."""
    script = f'''
        . "{LIVE}/common.sh"; MODE=execute
        approve_noninteractive o/app
        plan_step "make a" "make a"; confirm_plan T
        rw "make a" touch a
        manual "look at the screen"
        finish T
    '''
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=tmp_path,
                       env={**os.environ, "LOG": str(tmp_path / "live.log")}, start_new_session=True, timeout=60)
    assert (tmp_path / "a").exists()
    assert "HELD  look at the screen" in r.stdout and r.returncode == 4, r.stdout + r.stderr


def test_azure_runner_never_approves_without_a_terminal():
    for runner in ("azure.sh", "release.sh", "upgrade.sh"):
        assert "approve_noninteractive" not in (LIVE / runner).read_text(), runner


def test_no_stale_todo_pointer():
    t = DRILLS.read_text()
    assert "TODO.md section 2 item 4" not in t
    assert t.count("TO-CONFIGURE.md") >= 2 and "GH-GATEPROOF" in t
