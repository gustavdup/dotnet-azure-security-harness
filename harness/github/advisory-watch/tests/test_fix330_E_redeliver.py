"""I9 (3.3.0 review): when the run's state is not saved (delivery downstream failed), the next run
finds the same matches and sends them again, a KEV page included."""
import shutil

from .test_runner import go


def test_unsaved_state_resends_the_kev_page(tmp_path, components, rules):
    go(tmp_path, components, rules)                  # run 0: baseline of what exists
    before = tmp_path / "before.json"
    shutil.copy(tmp_path / "state.json", before)
    # Run 1 is the night the workflow does not save the state: start run 2 from the old state.
    _, _, sink = go(tmp_path, components, rules)
    shutil.copy(before, tmp_path / "state.json")
    st = (tmp_path / "state.json").read_text()
    assert "CVE-2025-68686" in st
    # Remove the KEV key as if run 1 had found it new; run 2 must send it again.
    import json
    d = json.loads(st)
    key = next(k for k in d["feeds"]["cisa_kev"]["seen"] if "CVE-2025-68686" in k)
    del d["feeds"]["cisa_kev"]["seen"][key]
    (tmp_path / "state.json").write_text(json.dumps(d))
    _, _, sink2 = go(tmp_path, components, rules)
    assert any(a["advisory_id"] == "CVE-2025-68686" and a["page"] for a in sink2.alerts())
