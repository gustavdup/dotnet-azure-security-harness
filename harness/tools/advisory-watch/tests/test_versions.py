import pytest

from advisory_watch.versions import VersionError, parse_range, parse_version, ranges_overlap


def test_parse_version_normalises():
    assert parse_version("v10.5.2") == (10, 5, 2)
    assert parse_version("10.0") == parse_version("10.0.0.0")
    assert parse_version("10.0.0-rc.1") == (10,)


@pytest.mark.parametrize(
    "ours,theirs,expected",
    [
        ("10.0.15", ">= 10.0.0, <= 10.0.15", True),  # GitHub advisory format
        ("10.0.16", ">= 10.0.0, <= 10.0.15", False),
        ("10.0.15", ">= 10.0.0, < 10.0.16", True),
        ("11.0.0", "= 11.0.0", True),
        ("7.4.12", ">=7.4.0|<=7.4.12", True),  # Fortinet CSAF format
        ("7.4.13", ">=7.4.0|<=7.4.12", False),
        (">=10.0.0, <11.0.0", "= 11.0.0", False),  # manifest range vs advisory point
        (">=10.0.0, <11.0.0", "< 10.0.3", True),
        ("10.5.2", "<10.5.2", False),
        ("1.2.3", "< 1.0.0 || >= 1.2.0, < 1.3.0", True),
    ],
)
def test_overlap(ours, theirs, expected):
    assert ranges_overlap(ours, theirs) is expected


def test_unknown_is_not_evaluated():
    assert ranges_overlap("unknown", "< 1.0") is None
    assert ranges_overlap("7.4.1", None) is None


def test_unrecognised_words_are_refused_not_guessed():
    with pytest.raises(VersionError):
        parse_range("7.2 all versions")
