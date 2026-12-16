"""I9 (3.3.0 review), the watch half: a KEV match is marked seen only in the state file of the run
that emitted it. When the workflow does not save that state (delivery downstream failed), the next
run starts from the older state and emits the same page again, with no edit to the state.
(3.3.0 final review T1: the earlier version deleted the key by hand, true of any unseen key. The
whole chain, watch -> notify -> state gate -> watch -> notify, is in
harness/tests/test_final_D_workflows.py.)"""
import json
import shutil

from .conftest import FIX, KEV_URL, FakeHttp
from .test_runner import go

CVE = "CVE-2025-68686"


def test_unsaved_state_resends_the_kev_page(tmp_path, components, rules):
    kev = json.loads((FIX / "cisa_kev.json").read_text(encoding="utf-8"))
    without = {**kev, "vulnerabilities": [v for v in kev["vulnerabilities"] if v.get("cveID") != CVE]}
    feeds = {"cisa_kev": {"enabled": True}}
    go(tmp_path, components, rules, http=FakeHttp({KEV_URL: json.dumps(without)}), feeds=feeds)   # before the entry exists
    before = tmp_path / "before.json"
    shutil.copy(tmp_path / "state.json", before)
    _, _, sink1 = go(tmp_path, components, rules, feeds=feeds)        # the entry appears: page
    assert [a for a in sink1.alerts() if a["advisory_id"] == CVE and a["page"]]
    _, _, again = go(tmp_path, components, rules, feeds=feeds)        # state saved: not again
    assert not [a for a in again.alerts() if a["advisory_id"] == CVE]
    shutil.copy(before, tmp_path / "state.json")                       # state of run 1 not saved
    _, _, sink2 = go(tmp_path, components, rules, feeds=feeds)
    assert [a for a in sink2.alerts() if a["advisory_id"] == CVE and a["page"]]
