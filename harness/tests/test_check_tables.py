"""3.3: the check tables in README, SETUP-GUIDE and docs/CHECKS.md are generated from checks.yml."""
import yaml

from harnesslib import checktable as CT


def test_generated_tables_match_checks_yml():
    stale = CT.update(write=False)
    assert not stale, f"run `python -m harnesslib.checktable` (from harness/lib): out of date: {stale}"


def test_every_check_is_in_the_table_title_first_and_id_small():
    table = CT.summary_table(CT.load())
    for c in CT.load():
        row = next(line for line in table.splitlines() if f"`{c['id']}`</sub>" in line)
        cells = [x.strip() for x in row.strip("|").split("|")]
        assert cells[0] == c["title"] and cells[1] == c["protects"], row
        assert cells[-1] == f"<sub>{c['tool']}, `{c['id']}`</sub>", row


def test_the_job_table_uses_the_workflow_job_names():
    names = CT.job_names()
    table = CT.jobs_table(CT.load(), names)
    pr_gate = [c for c in CT.load() if c["workflow"] == "pr-gate"]
    for c in pr_gate:
        assert any(names[c["job"]] in line and f"`{c['id']}`" in line for line in table.splitlines()), c["id"]


def test_a_changed_title_makes_the_tables_stale(tmp_path, monkeypatch):
    doc = yaml.safe_load(CT.CHECKS.read_text())
    doc["workflows"]["pr-gate"]["checks"][0]["title"] = "Something else"
    changed = tmp_path / "checks.yml"
    changed.write_text(yaml.safe_dump(doc))
    monkeypatch.setattr(CT, "CHECKS", changed)
    monkeypatch.setattr(CT, "load", lambda path=changed: [dict(c, workflow=wf) for wf, b in doc["workflows"].items()
                                                         for c in b["checks"]])
    assert set(CT.update(write=False)) >= {"harness/README.md", "harness/docs/SETUP-GUIDE.md", "harness/docs/CHECKS.md"}


def test_a_missing_marker_is_an_error():
    import pytest
    with pytest.raises(ValueError):
        CT.render("no markers here", "check-table", "x")
