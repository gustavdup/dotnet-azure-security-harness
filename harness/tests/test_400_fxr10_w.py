"""4.0.0-beta.5 review round 10, group W: the minor findings of rel-review-10-FIX, one regression test each.

FIX10-3: setup.sh self-improve and doctor name the real cause when python3 is too old or lacks PyYAML.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_z2_setup as Z  # noqa: E402

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent


# ------------------------------------------------------------------------------- FIX10-3

OLD_PY = """#!/bin/bash
# A stock macOS python3 (3.9 from the Command Line Tools): no -P, whatever is installed.
[ "$1" = "--version" ] && { echo "Python 3.9.6"; exit 0; }
for a in "$@"; do [ "$a" = "-P" ] && { echo "Unknown option: -P" >&2; exit 2; }; done
exec "{real}" "$@"
"""

NO_YAML_PY = """#!/bin/bash
# A python3 of 3.12 without PyYAML.
[ "$1" = "--version" ] && { echo "Python 3.12.4"; exit 0; }
for a in "$@"; do case "$a" in *"import yaml"*) echo "ModuleNotFoundError: No module named 'yaml'" >&2; exit 1 ;; esac; done
exec "{real}" "$@"
"""


def _box(tmp_path, fake: str) -> Z.Box:
    box = Z.Box(tmp_path, {}, {Z.REPO: Z.GOOD})
    (box.bin / "python3").write_text(fake.replace("{real}", sys.executable))
    return box


@pytest.mark.parametrize("cmd", [["self-improve", "settings"], ["self-improve", "on"]])
def test_an_old_python_is_named_with_its_version_not_a_missing_package(tmp_path, cmd):
    box = _box(tmp_path, OLD_PY)
    p = box.run(cmd)
    out = p.stdout + p.stderr
    assert p.returncode != 0
    assert "python3 is 3.9.6" in out and "needs Python 3.11 or later" in out and "SETUP-GUIDE.md 0.4" in out, out
    assert "pip install" not in out, out


def test_a_python_without_pyyaml_says_which_python_to_install_it_into(tmp_path):
    box = _box(tmp_path, NO_YAML_PY)
    p = box.run(["self-improve", "settings"])
    out = p.stdout + p.stderr
    assert p.returncode != 0
    assert "python3 3.12.4" in out and "has no PyYAML" in out and "install the packages of harness/requirements.txt into that Python" in out, out
    assert str(box.bin / "python3") in out, out


def test_doctor_reports_the_python_it_actually_uses(tmp_path):
    box = _box(tmp_path, OLD_PY)
    p = box.run(["doctor"], env={"STUB_AZ_SIGNED_IN": "0"})
    line = next((x for x in p.stdout.splitlines() if x.strip().startswith("python3")), "")
    assert "3.9.6" in line and str(box.bin / "python3") in line and "too old for self-improve" in line, p.stdout
    assert line.count("3.9.6") == 1, line
    assert "python3  ok" not in p.stdout
    # A good python: ok, with its version and path.
    box2 = Z.Box(tmp_path / "good", {}, {Z.REPO: Z.GOOD})
    p = box2.run(["doctor"], env={"STUB_AZ_SIGNED_IN": "0"})
    line = next((x for x in p.stdout.splitlines() if x.strip().startswith("python3")), "")
    assert line.split()[1] == "ok," and f"{sys.version_info[0]}.{sys.version_info[1]}." in line, p.stdout


# ------------------------------------------------------------------------------- FIX10-4

def test_every_private_harness_list_names_the_release_token():
    using = (HARNESS / "docs" / "USING.md").read_text(encoding="utf-8")
    checklist = using.split("**Private harness checklist.**")[1].split("\n### ")[0]
    assert "HARNESS_RELEASE_TOKEN" in checklist and "--app dependabot" in checklist
    readme = (HARNESS / "README.md").read_text(encoding="utf-8")
    assert "HARNESS_RELEASE_TOKEN" in readme.split("**Private harness repo.**")[1].split("\n\n")[0]
    guide = (HARNESS / "docs" / "SETUP-GUIDE.md").read_text(encoding="utf-8")
    appendix_b = guide.split("## Appendix B. Every variable and secret")[1].split("\n## ")[0]
    assert "| `HARNESS_RELEASE_TOKEN` | Secret |" in appendix_b


# ------------------------------------------------------------------------------- FIX10-5

@pytest.mark.parametrize("key, why", [("code_scanning", "was removed in 4.0.0-beta.5"), ("secret_scanning", "HARNESS_SECRET_PROTECTION"),
                                      ("dedlines", "is not a setting")])
def test_github_alerts_refuses_a_dead_or_unknown_key(key, why):
    from datetime import datetime, timezone

    from harnesslib import estate
    with pytest.raises(estate.DeadlineError, match=why):
        estate.deadlines({key: "on"})
    calls = []
    o = estate.github_alerts(lambda path: calls.append(path) or (200, []), "o/app", {"code_security": True}, datetime.now(timezone.utc),
                             {key: "off"}, {})
    assert (o.status, o.reason) == ("ERROR", "configuration_error") and why in o.detail and calls == []


def test_the_shipped_estate_files_hold_only_keys_that_are_read():
    import yaml

    from harnesslib import estate
    for f in (HARNESS / "config" / "estate.yml", HARNESS / "templates" / "settings" / "estate.yml", ROOT / ".harness" / "estate.yml"):
        cfg = yaml.safe_load(f.read_text())["github_alerts"]
        assert set(cfg) <= estate.ALERT_KEYS, f
        estate.deadlines(cfg)


# ------------------------------------------------------------------------------- FIX10-6

def test_the_secret_facts_download_runs_only_when_si_secret_alerts_uploaded_them():
    import yaml
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "self-improve.yml").read_text())
    job = wf["jobs"]["si-detect"]
    assert "si-secret-alerts" in job["needs"]
    step = next(s for s in job["steps"] if s.get("name") == "Secret scanning facts of si-secret-alerts")
    cond = step["if"]
    assert "needs.si-secret-alerts.result == 'success'" in cond and "needs.si-switch.outputs.missed_secrets == 'on'" in cond
    assert "missed_secrets" in wf["jobs"]["si-switch"]["outputs"]


def test_the_not_enabled_and_no_app_notices_name_the_off_switch():
    from harnesslib.selfimprove import detect_secrets as D
    for k in ("not_enabled", "no_app"):
        assert "missed_secrets.enabled: false" in D.NOTICES[k], k


# ------------------------------------------------------------------------------- FIX10-7

PLAIN = '{"sdk": {"version": "10.0.100", "rollForward": "latestFeature"}}'


@pytest.mark.parametrize("text", [
    PLAIN,
    "\ufeff" + PLAIN,                                                                # Visual Studio "UTF-8 with signature"
    '// pinned for the team\n{\n  "sdk": { "version": "10.0.100" } // the SDK\n}\n',
    '/* a\n block */ {"sdk": {/* inline */ "version": "10.0.100"}}',
    '\ufeff{"msbuild-sdks": {"x": "https://example.org//a/*b*/"}, "sdk": {"version": "10.0.100"}} // tail',
])
def test_global_json_is_read_as_the_dotnet_sdk_reads_it(text):
    from harnesslib import dotnet_currency as D
    assert D.read_global_json(text) == "10.0.100"
    # a // or /* inside a string is text, not a comment
    assert D.parse_global_json('{"a": "http://x/*y*/", "b": "q\\"//"}') == {"a": "http://x/*y*/", "b": 'q"//'}


@pytest.mark.parametrize("text, why", [('{"sdk": {}}', "sdk.version"), ('{"sdk": {"version": "1"} /* open', "not closed"),
                                       ("{sdk: 1}", "sdk.version")])
def test_a_broken_global_json_is_still_unreadable(text, why):
    from harnesslib import dotnet_currency as D
    with pytest.raises(D.MetadataError, match=why):
        D.read_global_json(text)


def test_pr09_and_hx_versions_read_a_global_json_with_a_bom_and_comments(tmp_path):
    from harnesslib import dotnet_currency as D
    (tmp_path / "global.json").write_bytes(("\ufeff// sdk pin\n" + PLAIN).encode("utf-8"))
    o = D.run(tmp_path, lambda url: (_ for _ in ()).throw(OSError("offline")), __import__("datetime").date(2026, 12, 23))
    assert o.reason != "global_json_unreadable", o.detail
    import yaml

    from harnesslib import prcomment as PC
    hints = PC.Hints.load(HARNESS / "config" / "fix-hints.yml")
    raw = yaml.safe_load((HARNESS / "config" / "fix-hints.yml").read_text())
    assert "PR-09:global_json_unreadable" in raw["reasons"] and hints is not None
    # HX-VERSIONS reads the same pin the same way.
    from harnesslib import versions as V
    pins = V.resolve_pins(tmp_path, V.Component("dotnet-sdk", ".NET SDK", "runtime", "manual", pinned_in="global.json"), V.Usage())
    assert (pins[0].version, pins[0].problem) == ("10.0.100", ""), pins


# ------------------------------------------------------------------------------- FIX10-8

def test_the_annotation_names_the_job_of_a_missing_result(tmp_path):
    import json

    from harnesslib import prcomment as PC
    row = {"check_id": "PR-06", "name": "Unit tests", "outcome": "BLOCK", "reason": "missing_result", "status": "MISSING"}
    vp = tmp_path / "verdict.json"
    vp.write_text(json.dumps({"overall": "FAIL", "rows": [row], "warn_gates": [], "errors": []}))
    _, notes = PC.check_output(vp, HARNESS / "config" / "fix-hints.yml", env={}, api=lambda *a: (0, None))
    note = next(n for n in notes if "PR-06" in n and n.startswith("::error "))
    job = PC.CHECK_JOB["PR-06"]
    assert f"Fix: Open the {job} job log and re-run the failed jobs." in note, note
    assert "{job}" not in note and "the  log" not in note
