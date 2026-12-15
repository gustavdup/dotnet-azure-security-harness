"""GHCR housekeeping (3.2.0): which ci-<commit> image versions may be deleted."""
from datetime import datetime, timezone
from pathlib import Path

import yaml

from harnesslib import ghcr as G

NOW = datetime(2026, 12, 15, tzinfo=timezone.utc)
SHA = "a" * 40
D1, D2, D3, D4, D5 = ("sha256:" + c * 64 for c in "12345")


def v(i, digest, tags, created="2026-10-01T00:00:00Z"):
    return {"id": i, "name": digest, "created_at": created, "metadata": {"container": {"tags": tags}}}


def test_only_old_ci_only_unpinned_tagged_versions_are_deleted():
    versions = [
        v(1, D1, [f"ci-{SHA}"]),                                  # old, ci only: delete
        v(2, D2, [f"ci-{'b' * 40}", "3.2.0"]),                    # also a release tag: keep
        v(3, D3, []),                                             # untagged (multi-arch child?): keep
        v(4, D4, [f"ci-{'c' * 40}"], created="2026-12-01T00:00:00Z"),  # too new: keep
        v(5, D5, [f"ci-{'d' * 40}"]),                             # pinned by a release: keep
        v(6, "sha256:zz", [f"ci-{SHA}"]),                         # not a digest: keep
        v(7, D1.replace("1", "7"), ["ci-short"]),                 # not ci-<40 hex>: keep
    ]
    picks = G.deletable(versions, {D5}, NOW, 30)
    assert [p["id"] for p in picks] == [1]


def test_release_digests_are_read_from_pinned_workflow_lines():
    text = f"  HARNESS_IMAGE: ghcr.io/o/r:3.1.3@{D2} # harness-image\n  HARNESS_IMAGE: ghcr.io/o/r:3.2.0@{D3}\n"
    assert G.release_digests([text]) == {D2, D3}


def test_cli_refuses_odd_names_and_short_ages(capsys, monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "x")
    assert G.main(["--owner", "o/../x", "--package", "p"]) == 2
    assert G.main(["--owner", "o", "--package", "p", "--min-age-days", "1"]) == 2


def test_workflow_is_dry_run_by_default_and_least_privilege():
    root = Path(__file__).resolve().parents[2]
    wf = yaml.safe_load((root / ".github/workflows/ghcr-cleanup.yml").read_text())
    job = wf["jobs"]["cleanup"]
    assert job["permissions"] == {"contents": "read", "packages": "write"}
    step = next(s for s in job["steps"] if s.get("name", "").startswith("Delete"))
    assert "--apply" in step["run"] and '[ "$APPLY" = "true" ] && args+=(--apply)' in step["run"]
    assert "vars.HARNESS_GHCR_CLEANUP == 'apply'" in step["env"]["APPLY"]
    on = wf.get("on") or wf[True]
    assert on["workflow_dispatch"]["inputs"]["apply"]["default"] is False
