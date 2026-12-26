"""Review r13 C1: a beta.4 product repo's harness bump must pass WF-01 and the pin check.

The beta.5 caller template's `verdict` step gained `shell: bash`. WF-01 and the pin check accept only the
pinned release's own template job (N2). install-callers writes that job; a pin-only bump (Dependabot moves
only the SHA and the comment) fails with a message naming the fix, so the bump is fixed on its branch
before it merges, never after (coordinator decision after the recheck of #354).

Offline. The "previous release" template is the current one without `shell: bash`, which is exactly how
v4.0.0-beta.4's verdict job reads (the CI checkout has no tags to read it from)."""
from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from harnesslib import guards, install as I, pincheck

HARNESS = Path(__file__).resolve().parents[1]
TEMPLATE = HARNESS / "templates" / "caller" / "pr-gate.yml"
SRC = "acme/harness"
OLD, NEW = "4" * 40, "5" * 40
P = ".github/workflows/pr-gate.yml"
SHELL = "        shell: bash\n"
FIX = "install-callers --version X --apply"


def _tpl_new() -> str:
    return TEMPLATE.read_text()


def _tpl_old() -> str:
    t = _tpl_new()
    assert t.count(SHELL) == 1
    return t.replace(SHELL, "", 1)


def _caller(tpl: str, sha: str, version: str) -> str:
    return tpl.replace("OWNER/HARNESS", SRC).replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v{version}")


def _job(tpl: str) -> dict:
    return yaml.safe_load(tpl)["jobs"]["verdict"]


def _get(templates: dict):
    """The harness source's contents API: {sha: pr-gate.yml template text}; anything else 404."""
    def get(path):
        p, _, q = path.partition("?")
        sha = q.removeprefix("ref=")
        if p != f"/repos/{SRC}/contents/harness/{pincheck.TEMPLATE}" or sha not in templates:
            return 404, None
        return 200, {"encoding": "base64", "content": base64.b64encode(templates[sha].encode()).decode()}
    return get


def _bump(old_caller: str, sha: str = NEW) -> str:
    """What Dependabot changes: the SHA and the version comment, nothing else."""
    return old_caller.replace(f"{OLD} # v4.0.0-beta.4", f"{sha} # v4.0.0-beta.5")


def _wf01(files: dict):
    return guards.workflow_hardening(files, harness_source=SRC, verdict_template=_job(_tpl_new()), channel="beta")


def test_the_templates_differ_only_by_the_shell_line():
    assert _job(_tpl_old()) != _job(_tpl_new())
    assert {k: v for k, v in _job(_tpl_old()).items() if k != "steps"} == {k: v for k, v in _job(_tpl_new()).items() if k != "steps"}


# ------------------------------------------------------------------ a pin-only bump: fails, naming the fix

def test_a_pin_only_bump_fails_wf01_and_the_pin_check_with_the_fix():
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    o = _wf01({P: head})
    # the whole of WF-01, unfiltered: the verdict job is the one problem
    assert o.status == "FAIL" and [f["rule"] for f in o.findings] == ["wf-verdict-template"], o.findings
    assert "in: steps" in o.detail and FIX in o.detail and "their own pull request" in o.detail and "never push onto its branch" in o.detail, o.detail
    out = [str(p) for p in pincheck.gate_caller_problems({P: head}, {P: base}, SRC, _get({OLD: _tpl_old(), NEW: _tpl_new()}))]
    assert len(out) == 1 and "differs from the release template" in out[0] and FIX in out[0], out


def test_the_base_release_template_is_never_accepted():
    """No base-pin route: the base pinning the release whose job the head kept does not help."""
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    src = (HARNESS / "lib" / "harnesslib" / "pincheck.py").read_text() + (HARNESS / "lib" / "harnesslib" / "guards.py").read_text()
    assert "base_verdict" not in src and "base_gate_pins" not in src
    assert pincheck.gate_caller_problems({P: head}, {P: base}, SRC, _get({OLD: _tpl_old(), NEW: _tpl_new()}))


# ------------------------------------------------------------------ install-callers on the bump's branch

def _harness(tmp: Path, version: str) -> Path:
    root = tmp / "h"
    home = root / "harness"
    (home / "templates").mkdir(parents=True)
    shutil.copytree(HARNESS / "templates" / "caller", home / "templates" / "caller")
    (home / "VERSION").write_text(version + "\n")
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
         "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main", "-C", str(root)]
    subprocess.run(g[:-2] + ["init", "-q", str(root)], check=True, capture_output=True)
    for args in (["remote", "add", "origin", "https://" + "github" + ".com/acme/harness.git"], ["add", "-A"],
                 ["commit", "-q", "-m", "release"], ["tag", "-a", f"v{version}", "-m", f"v{version}"]):
        subprocess.run(g + args, check=True, capture_output=True)
    return home


def _app(tmp: Path, files: dict) -> Path:
    app = tmp / "app"
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-C", str(app)]
    app.mkdir()
    subprocess.run(g + ["init", "-q"], check=True, capture_output=True)
    for rel, text in files.items():
        (app / rel).parent.mkdir(parents=True, exist_ok=True)
        (app / rel).write_bytes(text.encode())
    subprocess.run(g + ["add", "-A"], check=True, capture_output=True)
    subprocess.run(g + ["commit", "-q", "-m", "beta.4"], check=True, capture_output=True)
    return app


def test_set_verdict_keeps_another_job_indent_and_the_rest_byte_for_byte():
    old = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    # a caller written with four-space job keys
    lines = old.split("\n")
    i = lines.index("jobs:")
    four = "\n".join(lines[:i + 1] + [("  " + ln) if ln.strip() and not ln.startswith("#") else ln for ln in lines[i + 1:]])
    assert yaml.safe_load(four)["jobs"]["verdict"] == _job(_tpl_old())
    new, changed = I.set_verdict("x", four, _tpl_new())
    assert changed and yaml.safe_load(new)["jobs"]["verdict"] == _job(_tpl_new())
    assert new.split("    verdict:\n")[0] == four.split("    verdict:\n")[0]
    assert I.set_verdict("x", new, _tpl_new()) == (new, False)
    # CRLF in, CRLF out
    crlf, changed = I.set_verdict("x", old.replace("\n", "\r\n"), _tpl_new())
    assert changed and crlf.count("\n") == crlf.count("\r\n") and yaml.safe_load(crlf)["jobs"]["verdict"] == _job(_tpl_new())


def test_set_verdict_refuses_rather_than_guesses():
    old = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    no_job = old[:old.index("  verdict:\n")]
    with pytest.raises(I.Refused, match="by hand"):
        I.set_verdict("pr-gate.yml", no_job, _tpl_new())
    # a job whose text is not one plain block (here: a second `verdict:` key at the job indent)
    twice = old + "\n  verdict:\n    runs-on: x\n"
    with pytest.raises(I.Refused, match="by hand"):
        I.set_verdict("pr-gate.yml", twice, _tpl_new())
    new, changed = I.set_verdict("pr-gate.yml", old, _tpl_new())
    assert changed and yaml.safe_load(new)["jobs"]["verdict"] == _job(_tpl_new())


# ------------------------------------------------------------------ route 2: a pin-only bump (Dependabot)


def _g(app: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                           "-C", str(app), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_the_bump_after_install_callers_passes_and_so_does_the_next_pull_request(tmp_path):
    home = _harness(tmp_path, "4.0.0-beta.5")
    rel = _g(home.parent, "rev-parse", "HEAD")
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    base = base.replace("      settings-dir: .harness\n", "      settings-dir: .harness\n      # team note\n", 1)
    app = _app(tmp_path, {P: base})
    # Dependabot's commit on the bump branch: the pin only
    bumped = _bump(base, rel)
    (app / P).write_text(bumped)
    _g(app, "commit", "-qam", "bump")
    get = _get({OLD: _tpl_old(), rel: _tpl_new()})
    assert _wf01({P: bumped}).status == "FAIL"
    assert pincheck.gate_caller_problems({P: bumped}, {P: base}, SRC, get)
    # a person runs install-callers on that branch and pushes
    lines: list = []
    assert I.run(["--repo-dir", str(app), "--version", "4.0.0-beta.5", "--apply"], home=home, out=lines.append) == 0, lines
    fixed = (app / P).read_text()
    assert any(ln.strip().startswith(f"verdict {P}") for ln in "\n".join(lines).splitlines()), lines
    assert "# team note" in fixed and yaml.safe_load(fixed)["jobs"]["verdict"] == _job(_tpl_new())
    assert _wf01({P: fixed}).status == "PASS", _wf01({P: fixed}).detail
    assert pincheck.gate_caller_problems({P: fixed}, {P: base}, SRC, get) == []
    _g(app, "add", "-A")
    _g(app, "commit", "-qm", "install-callers")
    # a second run changes nothing in the verdict job
    lines2: list = []
    assert I.run(["--repo-dir", str(app), "--version", "4.0.0-beta.5", "--apply"], home=home, out=lines2.append) == 0
    assert not any(ln.strip().startswith("verdict ") for ln in "\n".join(lines2).splitlines()), lines2
    # the merged bump is the base of the next pull request, which changes something else: it passes
    nxt = fixed.replace("      # team note\n", "      # team note, edited\n", 1)
    assert _wf01({P: nxt}).status == "PASS"
    assert pincheck.gate_caller_problems({P: nxt}, {P: fixed}, SRC, get) == []


# ------------------------------------------------------------------ N2: a forged verdict job still fails

def _forged(t: str) -> str:
    out = t.replace('            pass) echo "harness verdict: pass"; exit 0 ;;', "            *) exit 0 ;;", 1)
    assert out != t
    return out


@pytest.mark.parametrize("which", ["old-job-bump", "new-job"])
def test_n2_a_forged_verdict_job_fails(which):
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _forged(_bump(base) if which == "old-job-bump" else _caller(_tpl_new(), NEW, "4.0.0-beta.5"))
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()})
    assert any(f["rule"] == "wf-verdict-template" for f in _wf01({P: head}).findings)
    out = [str(p) for p in pincheck.gate_caller_problems({P: head}, {P: base}, SRC, get)]
    assert any("differs from the release template" in m for m in out), out


def test_n2_a_forged_job_after_a_correct_bump_fails():
    good = _caller(_tpl_new(), NEW, "4.0.0-beta.5")
    get = _get({NEW: _tpl_new()})
    for head in (_forged(good), good.replace("    timeout-minutes: 5\n", "    timeout-minutes: 5\n    continue-on-error: true\n", 1)):
        assert head != good
        assert _wf01({P: head}).status == "FAIL"
        assert pincheck.gate_caller_problems({P: head}, {P: good}, SRC, get)
