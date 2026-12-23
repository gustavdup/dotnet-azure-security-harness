"""4.0.0 FX-R5 group H, FIX5-4: the reader token (HARNESS_SI_VARS_TOKEN) reaches a harness job only when
the caller passes it by name. install-callers adds the template's by-name secret lines an existing
self-improvement caller lacks (nothing else in the block changes), and doctor and HX-SELFIMPROVE say so
when a caller in the checkout still lacks one. Synthetic repos only (acme/app, acme/harness)."""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

from harnesslib import install as I
from harnesslib.selfimprove import health, names

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_400_install_callers import _app, _harness, _run, _wf, git  # noqa: E402

TOKEN_LINE = "      HARNESS_SI_VARS_TOKEN: ${{ secrets.HARNESS_SI_VARS_TOKEN }}\n"


def _old(name: str) -> str:
    """The caller as an earlier beta wrote it: pinned to an older commit, without the reader token line."""
    t = (HARNESS / "templates" / "caller" / name).read_text()
    assert TOKEN_LINE in t
    return t.replace("OWNER/HARNESS", "acme/harness").replace(
        "CHANGE-ME-40-char-commit-sha # vX.Y.Z", "a" * 40 + " # v4.0.0-beta.2").replace(TOKEN_LINE, "")


def _secrets(text: str) -> dict:
    data = yaml.safe_load(text)
    (job,) = data["jobs"].values()
    return job.get("secrets") or {}


def test_install_adds_the_reader_token_line_to_both_callers(tmp_path):
    home, sha = _harness(tmp_path, version="4.0.0-beta.3")
    app = _app(tmp_path, {f".github/workflows/{n}": _old(n) for n in I.OPTIONAL})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    files = _wf(app)
    for n in I.OPTIONAL:
        assert f"secret .github/workflows/{n}: added HARNESS_SI_VARS_TOKEN to secrets: (passed by name)" in text
        sec = _secrets(files[n])
        assert sec[names.SECRET_VARS_TOKEN] == "${{ secrets.HARNESS_SI_VARS_TOKEN }}"
        # the other five stay, in their order, and the new one comes last
        assert list(sec)[:-1] == list(_secrets(_old(n))) and list(sec)[-1] == names.SECRET_VARS_TOKEN
        assert f"@{sha} # v4.0.0-beta.3" in files[n]
        assert files[n] == (HARNESS / "templates" / "caller" / n).read_text().replace("OWNER/HARNESS", "acme/harness") \
            .replace("CHANGE-ME-40-char-commit-sha # vX.Y.Z", f"{sha} # v4.0.0-beta.3")
        assert f"{n} differs from" not in text
    # a second run changes nothing
    git(app, "add", "-A")
    git(app, "commit", "-q", "-m", "callers")
    code, text = _run(app, home, "--apply")
    assert code == 0 and "secret " not in text and _wf(app) == files


def test_a_renamed_self_improvement_caller_gets_the_line_too(tmp_path):
    home, _ = _harness(tmp_path)
    app = _app(tmp_path, {".github/workflows/si.yml": _old("self-improve.yml"),
                          ".github/workflows/self-improve-pr.yml": _old("self-improve-pr.yml")})
    code, text = _run(app, home, "--apply")
    assert code == 0, text
    assert names.SECRET_VARS_TOKEN in _secrets(_wf(app)["si.yml"])
    assert "secret .github/workflows/si.yml: added HARNESS_SI_VARS_TOKEN" in text


def test_add_secrets_keeps_a_teams_own_lines_and_line_ends():
    tpl = (HARNESS / "templates" / "caller" / "self-improve.yml").read_text()
    old = _old("self-improve.yml").replace(
        "      HARNESS_SI_APP_PRIVATE_KEY: ${{ secrets.HARNESS_SI_APP_PRIVATE_KEY }}\n",
        "      HARNESS_SI_APP_PRIVATE_KEY: ${{ secrets.HARNESS_SI_APP_PRIVATE_KEY }}\n      # our own note\n")
    new, added = I.add_secrets(old.replace("\n", "\r\n"), tpl)
    assert added == [names.SECRET_VARS_TOKEN] and "\r\n      HARNESS_SI_VARS_TOKEN: ${{ secrets.HARNESS_SI_VARS_TOKEN }}\r\n" in new
    assert "# our own note" in new and new.count("\n") == old.count("\n") + 1
    # `secrets: inherit` (refused by WF-01 anyway) or no block: not changed
    inh = old.replace(old[old.index("    secrets:\n"):], "    secrets: inherit\n")
    assert I.add_secrets(inh, tpl) == (inh, [])


def test_doctor_and_health_name_a_caller_that_does_not_pass_the_token(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "self-improve.yml").write_text(_old("self-improve.yml"))
    (root / ".github" / "workflows" / "self-improve-pr.yml").write_text(
        (HARNESS / "templates" / "caller" / "self-improve-pr.yml").read_text())
    missing = health.callers_missing_secrets(HARNESS, root)
    assert missing == {".github/workflows/self-improve.yml": [names.SECRET_VARS_TOKEN]}
    line = health.callers_text(missing)
    assert "does not pass HARNESS_SI_VARS_TOKEN" in line and "install-callers adds them" in line
    monkeypatch.setenv("HARNESS_REPO_ROOT", str(root))
    monkeypatch.setenv("HARNESS_HOME", str(HARNESS))
    s = health.gather({"HARNESS_HOME": str(HARNESS)}, client=None)
    assert s["callers_missing_secrets"] == missing
    from harnesslib.selfimprove import config
    st = config.load(allow_fake=True)
    import dataclasses
    st = dataclasses.replace(st, enabled=True, provider="fake")
    found = health.problems({**s, "enabled": True}, st, {})
    assert any("does not pass HARNESS_SI_VARS_TOKEN" in p and p.endswith("(warning, it still works)") for p in found)
    # the current callers: nothing to say
    (root / ".github" / "workflows" / "self-improve.yml").write_text(
        (HARNESS / "templates" / "caller" / "self-improve.yml").read_text())
    assert health.callers_missing_secrets(HARNESS, root) == {}


def test_the_harness_repos_reusable_workflow_is_no_caller():
    assert health.callers_missing_secrets(HARNESS, HARNESS.parent) == {}
