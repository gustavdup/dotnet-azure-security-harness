"""M16 (3.3.0 review): a pre-release, a dashed span, an empty interval or a list of versions never
reads as "named but not affected". Each case is True or "not evaluated" (VersionError, which the
matcher still reports)."""
import pytest

from advisory_watch.matching import match_advisory
from advisory_watch.models import Advisory, Affected, Component
from advisory_watch.versions import VersionError, ranges_overlap


@pytest.mark.parametrize("comp,rng", [
    ("10.0.0-rc.1", "< 10.0.0"),
    ("10.0.0-rc.1", ">= 10.0.0-preview.1.25080.5, < 10.0.0-rc.2.25502.107"),
    ("1.2.3", "> 1.2.3-beta"),
    ("10.0.3", "10.0.0-10.0.5"),
])
def test_prerelease_or_dashed_is_not_evaluated(comp, rng):
    with pytest.raises(VersionError):
        ranges_overlap(comp, rng)


def test_list_of_versions_is_a_union():
    assert ranges_overlap("7.2.5", "7.2.4, 7.2.5, 7.2.6") is True
    assert ranges_overlap("7.2.9", "7.2.4, 7.2.5, 7.2.6") is False


def test_empty_interval_is_not_evaluated():
    with pytest.raises(VersionError):
        ranges_overlap("1.0.0", ">= 2.0.0, < 1.0.0")


def test_plain_ranges_unchanged():
    assert ranges_overlap("10.0.15", ">= 10.0.0, <= 10.0.15") is True
    assert ranges_overlap("10.0.16", ">= 10.0.0, <= 10.0.15") is False
    assert ranges_overlap("7.2.12", ">=7.2.0|<=7.2.12") is True
    assert ranges_overlap("1.0.0+build5", "<= 1.0.0") is True


def test_rc_component_still_matches_an_advisory():
    comp = Component(id="rt", name="rt", vendor="Microsoft", product="rt", internet_facing=True, owner="o", version="10.0.0-rc.1",
                     packages=[{"ecosystem": "nuget", "name": "Pkg"}])
    adv = Advisory(feed="github_advisories", advisory_id="GHSA-x", title="t", summary="s", url="",
                   affected=[Affected(kind="package", ecosystem="nuget", name="Pkg", version_range="< 10.0.0")])
    m = match_advisory(adv, comp)
    assert m is not None and "not evaluated" in m.basis
