"""Plain names (3.3): every check in checks.yml carries title, protects, tool, group and internal."""
from pathlib import Path

import yaml

HARNESS = Path(__file__).resolve().parents[1]
GROUPS = ("Secrets", "Dependencies", "Code", "Tests", "Infrastructure", "Pipeline and exceptions")
FIELDS = ("title", "protects", "tool", "group", "internal")


def _checks():
    reg = yaml.safe_load((HARNESS / "config" / "checks.yml").read_text(encoding="utf-8"))
    for wf, body in reg["workflows"].items():
        for c in body["checks"]:
            yield wf, c


def test_every_check_has_plain_name_fields():
    missing = [f"{wf}/{c['id']}: {f}" for wf, c in _checks() for f in FIELDS if f not in c]
    assert not missing, f"checks.yml entries missing plain-name fields: {missing}"


def test_plain_name_fields_are_well_formed():
    bad = []
    for wf, c in _checks():
        for f in ("title", "protects", "tool"):
            v = c.get(f)
            if not isinstance(v, str) or not v.strip():
                bad.append(f"{c['id']}: {f} must be a non-empty string")
            elif "—" in v:
                bad.append(f"{c['id']}: {f} has an em dash")
        if c.get("group") not in GROUPS:
            bad.append(f"{c['id']}: group {c.get('group')!r} is not one of {GROUPS}")
        if not isinstance(c.get("internal"), bool):
            bad.append(f"{c['id']}: internal must be true or false")
        if c.get("title") == c.get("id"):
            bad.append(f"{c['id']}: title repeats the id")
    assert not bad, bad


def test_titles_are_unique():
    titles = [c["title"] for _, c in _checks()]
    dupes = sorted({t for t in titles if titles.count(t) > 1})
    assert not dupes, f"two checks share a title: {dupes}"


def test_registry_still_loads():
    from harnesslib import policy as P
    reg = P.load_registry(HARNESS / "config" / "checks.yml")
    assert reg.find("PR-04") is not None
