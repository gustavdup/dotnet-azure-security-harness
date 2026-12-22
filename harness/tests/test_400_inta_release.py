"""4.0.0 integration (INT-A): HX-RELEASE checks beta tags too (vX.Y.Z-beta.N, a GitHub pre-release),
in release order: a beta sorts before its final."""
from __future__ import annotations

from harnesslib import estate as E
from harnesslib.releasecheck import Row


def test_beta_tags_are_checked_in_release_order():
    checked = []

    def verify(tag):
        checked.append(tag)
        return [Row("lineage", "PASS", "")]
    tags = ["v4.0.0", "v4.0.0-beta.10", "v4.0.0-beta.2", "v3.9.9", "v4.0.0-rc.1", "v4.0.0-beta", "latest", "v3.3.0-beta.1"]
    o = E.release_tags(tags, verify, {"min_version": "3.4.0"})
    assert checked == ["v3.9.9", "v4.0.0-beta.2", "v4.0.0-beta.10", "v4.0.0"]
    assert o.status == "PASS" and "4 release tag(s) verified" in o.detail and "1 tag(s) before" in o.detail


def test_a_bad_beta_fails():
    o = E.release_tags(["v4.0.0-beta.1"], lambda t: [Row("reviewed", "FAIL", "no gate run")], {"min_version": "4.0.0-beta.1"})
    assert (o.status, o.reason) == ("FAIL", "release_not_genuine") and "v4.0.0-beta.1" in o.detail


def test_floor_forms():
    assert E.release_tags([], None, {"min_version": "v4.0.0"}).detail == "no release tag at or after v4.0.0 yet"
    assert E.release_tags([], None, {"min_version": "4.0.0-beta"}).reason == "configuration_error"
    # The final's floor leaves its betas out (they come before it).
    assert E.release_tags(["v4.0.0-beta.3"], None, {"min_version": "4.0.0"}).status == "PASS"
