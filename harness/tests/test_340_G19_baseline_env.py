"""3.4.0 G19: the baseline plant's "applied" state carries every environment the config lists.

The fake gh serves a static recording; apply's writes are recorded, not served back. An environment
added to .harness/baseline.toml after the recording (harness-estate) must be added to the applied
state the way apply leaves it, or the control verify reports env.<name>.exists FAIL.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "validate" / "plants"))

import baseline as BL  # noqa: E402

CFG = """
[environments.harness-main]
deploy_from = "default_branch"

[environments.new-env]
deploy_from = "default_branch"
deploy_tag_patterns = ["v*"]
required_reviewers = ["someone"]

[environments.open-env]
deploy_from = "any"
"""


def _envs(db):
    _, body = BL.split_(db[f"{BL.B}/environments?per_page=100"])
    return {e["name"]: e for e in body["environments"]}


def test_config_envs_adds_missing_environments_as_apply_leaves_them():
    db = json.loads(BL.RECORDING.read_text())
    before = _envs(db)
    BL.config_envs(db, CFG)
    after = _envs(db)
    assert after["harness-main"] == before["harness-main"]          # recorded ones untouched
    new = after["new-env"]
    assert new["deployment_branch_policy"] == {"protected_branches": False, "custom_branch_policies": True}
    assert new["can_admins_bypass"] is False
    assert [r["reviewer"]["login"] for r in new["protection_rules"][0]["reviewers"]] == ["someone"]
    _, pol = BL.split_(db[f"{BL.B}/environments/new-env/deployment-branch-policies?per_page=100"])
    assert pol["branch_policies"] == [{"name": "main", "type": "branch"}, {"name": "v*", "type": "tag"}]
    assert after["open-env"]["deployment_branch_policy"] is None
    assert f"{BL.B}/environments/open-env/deployment-branch-policies?per_page=100" not in db


def test_repo_config_environments_are_all_in_the_applied_state():
    cfg = (ROOT / ".harness" / "baseline.toml").read_text()
    import tomllib
    db = BL.applied(json.loads(BL.RECORDING.read_text()), split=BL.split_tags(ROOT))
    BL.config_envs(db, cfg)
    assert set(tomllib.loads(cfg)["environments"]) <= set(_envs(db))


def test_applied_state_has_every_required_label_and_branch_policy_of_the_repo_config():
    # 4.0.0: the self-improvement labels and harness-release's feature/** policy came after the recording.
    db = BL.applied(json.loads(BL.RECORDING.read_text()))
    cfg = (ROOT / ".harness" / "baseline.toml").read_text()
    BL.config_envs(db, cfg)
    BL.config_state(db, ROOT)
    st, fails, out = BL.verify(ROOT, db, cfg)
    assert not [f for f in fails if f.startswith(("labels.", "env."))], fails
    for name in ("harness-self-improve", "harness-drills", "harness-release"):
        assert f"env.{name}.exists" in out and f"env.{name}.exists" not in fails, name
    assert "`labels.harness-si`" in out
