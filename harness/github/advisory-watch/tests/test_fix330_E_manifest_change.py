"""M18 (3.3.0 review): a new component or a corrected version is checked against the full history
of the windowed feeds once, not only their lookback window."""
import copy

import pytest

from advisory_watch.runner import RunOptions, run

from .conftest import NOW, FakeHttp
from .test_runner import Collect

GHSA = "https://api.github.com/advisories"


class OldOnly(FakeHttp):
    """The GHSA fixture holds only "old" advisories: a windowed query (updated=...) finds nothing."""

    def __init__(self):
        super().__init__()
        self.params = []

    def get(self, url, params=None, headers=None):
        if url == GHSA:
            self.params.append(dict(params or {}))
            if params and "updated" in params:
                return type(super().get(url))(url, 200, "[]", {})
        return super().get(url, params, headers)


def _go(tmp_path, comps, rules, http):
    sink = Collect()
    feeds = {"github_advisories": {"enabled": True}}
    code, summary = run(comps, rules, tmp_path / "state.json", [sink], http, RunOptions(feeds=feeds), now=NOW)
    return summary, sink


def test_new_package_reads_full_history_once(tmp_path, components, rules):
    before = copy.deepcopy(components)
    rt = next(c for c in before if c.id == "dotnet-runtime")
    keep = rt.packages[:1]
    rt.packages = keep                                     # manifest A: fewer packages
    s1, _ = _go(tmp_path, before, rules, OldOnly())
    assert s1["feeds"]["github_advisories"]["full_history"] is False
    h2 = OldOnly()
    s2, sink2 = _go(tmp_path, components, rules, h2)        # manifest B: packages added
    assert s2["feeds"]["github_advisories"]["full_history"] is True
    assert all("updated" not in p for p in h2.params if p)
    assert [a for a in sink2.alerts() if a["source"] == "github_advisories"], "old advisories for the new package alert"
    h3 = OldOnly()
    s3, sink3 = _go(tmp_path, components, rules, h3)        # unchanged: back to the window
    assert s3["feeds"]["github_advisories"]["full_history"] is False
    assert any("updated" in p for p in h3.params if p) and not sink3.alerts()


def _go_owner(tmp_path, comps, rules, http, estate_owner=True):
    sink = Collect()
    feeds = {"github_advisories": {"enabled": True}}
    code, summary = run(comps, rules, tmp_path / "state.json", [sink], http, RunOptions(feeds=feeds, estate_owner=estate_owner), now=NOW)
    return summary



@pytest.mark.parametrize("change", ["managed_by", "scope", "estate_owner"])
def test_managed_by_scope_and_the_owner_flag_read_full_history_once(tmp_path, components, rules, change):
    """3.3.1 K4: the hash holds managed_by, scope and the estate owner flag, so a change in any of
    them reads the long history once (a component moved to team, or a new estate owner)."""
    assert _go_owner(tmp_path, components, rules, OldOnly())["feeds"]["github_advisories"]["full_history"] is False
    after = copy.deepcopy(components)
    rt = next(c for c in after if c.id == "dotnet-runtime")
    owner = True
    if change == "managed_by":
        rt.managed_by = "vendor" if rt.managed_by == "team" else "team"
    elif change == "scope":
        rt.scope = "estate" if rt.scope == "repo" else "repo"
    else:
        owner = False
    s = _go_owner(tmp_path, after, rules, OldOnly(), estate_owner=owner)
    assert s["feeds"]["github_advisories"]["full_history"] is True
    s = _go_owner(tmp_path, after, rules, OldOnly(), estate_owner=owner)
    assert s["feeds"]["github_advisories"]["full_history"] is False
