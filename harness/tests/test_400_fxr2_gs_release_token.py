"""4.0.0 FXR2-GS, DOCS-5 and GATE-12: a private harness repo. WF-01's release lookup uses the caller's
HARNESS_RELEASE_TOKEN when it is set (the job token cannot read another private repo), and a harness
repo that cannot be read at all is an ERROR that names the token, never "no such tag"."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from test_400_w1_workflows_si import SRC, FakeReleases, _caller

from harnesslib import guards as G
from harnesslib import releasecheck as RC

ROOT = Path(__file__).resolve().parents[2]


def test_a_harness_repo_the_token_cannot_read_is_an_error_naming_the_token():
    fake = FakeReleases({}, {}, repo_visible=False)
    with pytest.raises(G.ReleaseLookupFailed) as exc:
        G.release_pin_problems({"self-improve.yml": _caller()}, SRC, fake)
    assert "cannot be read with this token" in str(exc.value) and G.RELEASE_TOKEN_ENV in str(exc.value)


def test_a_readable_harness_repo_without_the_tag_is_still_a_finding():
    probs = G.release_pin_problems({"self-improve.yml": _caller()}, SRC, FakeReleases({}, {}))
    assert [p.rule for p in probs] == ["wf-harness-release"] and "no tag v4.0.0" in str(probs[0])


def test_the_live_lookup_uses_the_release_token_when_set(monkeypatch):
    seen = []
    monkeypatch.setattr(RC, "live_gh_get", lambda path, token=None: seen.append((path, token)) or (200, {}))
    monkeypatch.delenv("HARNESS_SI_FAKEGH", raising=False)
    monkeypatch.setenv(G.RELEASE_TOKEN_ENV, "read-only-harness-token")
    G._release_lookup()("/repos/x/y")
    monkeypatch.setenv(G.RELEASE_TOKEN_ENV, "")
    G._release_lookup()("/repos/x/z")
    assert seen == [("/repos/x/y", "read-only-harness-token"), ("/repos/x/z", None)]


def test_the_gate_passes_the_secret_to_the_wf01_step_only():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text())
    assert wf[True]["workflow_call"]["secrets"]["HARNESS_RELEASE_TOKEN"]["required"] is False
    users = []
    for jname, job in wf["jobs"].items():
        for st in job.get("steps") or []:
            if "HARNESS_RELEASE_TOKEN" in yaml.safe_dump(st):
                users.append((jname, st.get("name")))
    assert len(users) == 1 and "WF-01" in users[0][1], users
    caller = yaml.safe_load((ROOT / "harness" / "templates" / "caller" / "pr-gate.yml").read_text())
    assert caller["jobs"]["harness"]["secrets"]["HARNESS_RELEASE_TOKEN"] == "${{ secrets.HARNESS_RELEASE_TOKEN }}"
