"""Review r13 C1: a beta.4 product repo's harness bump must pass WF-01 and the pin check by both routes.

- install-callers writes the release template's `verdict` job (the beta.5 template gained `shell: bash`);
- a bump that moves only the pin (Dependabot) keeps the old job: WF-01 and the pin check accept the
  verdict job of the release the base commit's same caller pins, read from the harness source, and
  nothing else (the N2 protection: a forged verdict job still fails).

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


def _get(templates: dict, calls: list | None = None):
    """The harness source's contents API: {sha: pr-gate.yml template text}; anything else 404."""
    def get(path):
        p, _, q = path.partition("?")
        if calls is not None:
            calls.append(path)
        sha = q.removeprefix("ref=")
        if p != f"/repos/{SRC}/contents/harness/{pincheck.TEMPLATE}" or sha not in templates:
            return 404, None
        return 200, {"encoding": "base64", "content": base64.b64encode(templates[sha].encode()).decode()}
    return get


def _bump(old_caller: str) -> str:
    """What Dependabot changes: the SHA and the version comment, nothing else."""
    return old_caller.replace(f"{OLD} # v4.0.0-beta.4", f"{NEW} # v4.0.0-beta.5")


def _verdict_msgs(problems) -> list:
    return [str(p) for p in problems if "verdict" in str(p)]


def _wf01(head: str, base: str | None, get=None) -> list:
    from harnesslib import __main__ as M
    files = {P: head}
    prior = M._base_verdict({"pr-gate.yml": base}, files, SRC, get=get) if base is not None else None
    return _verdict_msgs(guards.harness_source_problems(files, SRC, _job(_tpl_new()), channel="beta", base_verdict=prior))


def test_the_templates_differ_only_by_the_shell_line():
    assert _job(_tpl_old()) != _job(_tpl_new())
    assert {k: v for k, v in _job(_tpl_old()).items() if k != "steps"} == {k: v for k, v in _job(_tpl_new()).items() if k != "steps"}


# ------------------------------------------------------------------ the bug, as the review reproduced it

def test_repro_a_pin_only_bump_fails_wf01_without_the_base_release():
    head = _bump(_caller(_tpl_old(), OLD, "4.0.0-beta.4"))
    msgs = _wf01(head, None)
    assert any("verdict differs from the template job" in m and "steps" in m for m in msgs), msgs
    assert any("install-callers --apply" in m for m in msgs), msgs


# ------------------------------------------------------------------ route 1: install-callers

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


@pytest.mark.parametrize("crlf", [False, True])
def test_install_callers_writes_the_release_verdict_job_and_wf01_passes(tmp_path, crlf):
    home = _harness(tmp_path, "4.0.0-beta.5")
    old = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    # a team edit outside the verdict job stays
    old = old.replace("      settings-dir: .harness\n", "      settings-dir: .harness\n      # team note\n", 1)
    if crlf:
        old = old.replace("\n", "\r\n")
    app = _app(tmp_path, {P: old})
    lines: list = []
    assert I.run(["--repo-dir", str(app), "--apply"], home=home, out=lines.append) == 0, lines
    text = (app / P).read_bytes().decode()
    assert any(ln.strip().startswith("verdict .github/workflows/pr-gate.yml") for ln in "\n".join(lines).splitlines()), lines
    # (install-callers reads and writes the callers as text, so line ends come out as LF either way)
    assert "# team note" in text
    doc = yaml.safe_load(text)
    assert doc["jobs"]["verdict"] == _job(_tpl_new())
    sha = doc["jobs"]["harness"]["uses"].split("@")[1]
    assert re_sha(sha)
    # WF-01, from the new release only (no base): the rewritten job passes
    assert _verdict_msgs(guards.harness_source_problems({P: text}, SRC, _job(_tpl_new()), channel="beta")) == []
    # the pin check, base at beta.4: passes too
    get = _get({sha: _tpl_new(), OLD: _tpl_old()})
    assert pincheck.gate_caller_problems({P: text}, {P: old}, SRC, get) == []
    # a second run (after the commit) changes nothing in the verdict job
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(app)]
    subprocess.run(g + ["add", "-A"], check=True, capture_output=True)
    subprocess.run(g + ["commit", "-q", "-m", "b5"], check=True, capture_output=True)
    lines2: list = []
    assert I.run(["--repo-dir", str(app), "--apply"], home=home, out=lines2.append) == 0
    assert not any(ln.strip().startswith("verdict ") for ln in "\n".join(lines2).splitlines()), lines2


def re_sha(s: str) -> bool:
    return len(s) == 40 and all(c in "0123456789abcdef" for c in s)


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

def test_dependabot_bump_keeps_the_base_release_job_and_passes_wf01_and_the_pin_check():
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    calls: list = []
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()}, calls)
    assert _wf01(head, base, get) == []
    assert any(f"ref={OLD}" in c for c in calls), calls
    assert pincheck.gate_caller_problems({P: head}, {P: base}, SRC, get) == []
    # the new release's own job passes as well, and reads nothing from the base release
    calls.clear()
    current = _caller(_tpl_new(), NEW, "4.0.0-beta.5")
    assert _wf01(current, base, get) == []
    assert pincheck.gate_caller_problems({P: current}, {P: base}, SRC, get) == []
    assert not any(f"ref={OLD}" in c for c in calls), calls


def test_dependabot_bump_passes_the_whole_of_wf01_not_only_the_verdict_rule():
    """Every WF-01 rule, unfiltered, on a caller where only the pin and its comment moved."""
    from harnesslib import __main__ as M
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()})
    prior = M._base_verdict({"pr-gate.yml": base}, {P: head}, SRC, get=get)
    o = guards.workflow_hardening({P: head}, harness_source=SRC, verdict_template=_job(_tpl_new()), channel="beta",
                                  base_verdict=prior)
    assert o.status == "PASS", (o.detail, o.findings)
    o = guards.workflow_hardening({P: head}, harness_source=SRC, verdict_template=_job(_tpl_new()), channel="beta")
    assert o.status == "FAIL" and [f["rule"] for f in o.findings] == ["wf-verdict-template"], o.findings


def test_the_base_verdict_is_read_only_in_the_gate_lookup(monkeypatch):
    """No get: only with HARNESS_WF_RELEASE_CHECK=1 (the gate sets it), through the release lookup."""
    from harnesslib import __main__ as M
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    monkeypatch.delenv(guards.RELEASE_CHECK_ENV, raising=False)
    assert M._base_verdict({"pr-gate.yml": base}, {P: head}, SRC) is None
    monkeypatch.setenv(guards.RELEASE_CHECK_ENV, "1")
    monkeypatch.setattr(guards, "_release_lookup", lambda harness=True: _get({OLD: _tpl_old()}))
    fn = M._base_verdict({"pr-gate.yml": base}, {P: head}, SRC)
    assert fn("pr-gate.yml") == _job(_tpl_old()) and fn("other.yml") is None


def test_cmd_wf_guard_passes_the_base_release_to_wf01():
    src = (HARNESS / "lib" / "harnesslib" / "__main__.py").read_text()
    assert "base_verdict=prior" in src and "prior = _base_verdict(base_files, files, source)" in src


# ------------------------------------------------------------------ N2: a forged verdict job still fails

def _forged(t: str) -> str:
    out = t.replace('            pass) echo "harness verdict: pass"; exit 0 ;;', "            *) exit 0 ;;", 1)
    assert out != t
    return out


def test_n2_a_forged_verdict_job_fails_on_a_bump_pull_request():
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()})
    for head in (_forged(_bump(base)), _forged(_caller(_tpl_new(), NEW, "4.0.0-beta.5"))):
        assert any("differs from the template job" in m for m in _wf01(head, base, get))
        out = [str(p) for p in pincheck.gate_caller_problems({P: head}, {P: base}, SRC, get)]
        assert any("differs from the release template" in m for m in out), out


def test_n2_the_base_job_counts_only_when_the_base_pins_another_release_in_the_same_file():
    old_job_at_new = _caller(_tpl_old(), NEW, "4.0.0-beta.5")
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()})
    # after the bump merged: base and head pin the same release, the old job is refused again
    base_same = _caller(_tpl_new(), NEW, "4.0.0-beta.5")
    assert _wf01(old_job_at_new, base_same, get)
    assert pincheck.gate_caller_problems({P: old_job_at_new}, {P: base_same}, SRC, get)
    # the base's beta.4 gate caller is another file: nothing for pr-gate.yml
    old_base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    from harnesslib import __main__ as M
    files = {P: old_job_at_new}
    prior = M._base_verdict({"gate-old.yml": old_base}, files, SRC, get=get)
    assert _verdict_msgs(guards.harness_source_problems(files, SRC, _job(_tpl_new()), channel="beta", base_verdict=prior))
    assert pincheck.gate_caller_problems(files, {".github/workflows/gate-old.yml": old_base}, SRC, get)


def test_n2_a_base_pin_of_another_repo_or_under_another_job_is_not_read():
    get = _get({OLD: _tpl_old(), NEW: _tpl_new()})
    head = _caller(_tpl_old(), NEW, "4.0.0-beta.5")
    other = _caller(_tpl_old(), OLD, "4.0.0-beta.4").replace(f"{SRC}/.github", "evil/harness/.github")
    assert guards.base_gate_pins({"pr-gate.yml": other}, SRC) == {}
    assert _wf01(head, other, get)
    moved = _caller(_tpl_old(), OLD, "4.0.0-beta.4").replace("  harness:\n", "  gate:\n", 1)
    assert guards.base_gate_pins({"pr-gate.yml": moved}, SRC) == {}
    assert _wf01(head, moved, get)


def test_n2_a_base_release_that_cannot_be_read_never_passes():
    base = _caller(_tpl_old(), OLD, "4.0.0-beta.4")
    head = _bump(base)
    get = _get({NEW: _tpl_new()})       # the base release's template: 404
    assert any("differs from the template job" in m for m in _wf01(head, base, get))
    with pytest.raises(pincheck.CheckFailed):
        pincheck.gate_caller_problems({P: head}, {P: base}, SRC, get)
