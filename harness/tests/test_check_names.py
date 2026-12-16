"""Plain names (3.3): every check in checks.yml carries title, protects, tool, group and internal."""
import subprocess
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
            elif "\u2014" in v:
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


def test_no_em_or_en_dash_in_any_tracked_file():
    """Public content has no em or en dash (write a colon, a comma or two sentences). Every file git
    tracks, not a folder list; this file writes the dash as an escape so it needs no exemption."""
    root = HARNESS.parent
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
    if out.returncode != 0:
        import pytest
        pytest.skip("not a git checkout: harness/validate/docs_check.py makes the same check")
    dashes = ("\u2013", "\u2014")
    found = []
    for rel in filter(None, out.stdout.decode("utf-8").split("\0")):
        p = root / rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue   # a binary file
        for no, line in enumerate(text.splitlines(), 1):
            if any(d in line for d in dashes):
                found.append(f"{rel}:{no}")
    assert not found, f"em or en dash in tracked files: {found}"


def _docs_check(*args, root=None):
    script = HARNESS / "validate" / "docs_check.py"
    env = {k: v for k, v in __import__("os").environ.items() if k != "HARNESS_DOCS_DENYLIST"}
    return subprocess.run([__import__("sys").executable, str(script), "--root", str(root or HARNESS.parent), *args],
                          capture_output=True, text=True, env=env)


def test_docs_check_without_denylist_fails_and_says_names_not_checked():
    r = _docs_check()
    assert r.returncode == 1, r.stdout
    assert "names NOT checked" in r.stdout and "T7 FAIL" in r.stdout


def test_docs_check_with_denylist_checks_names_and_skip_names_says_so(tmp_path):
    names = tmp_path / "names.txt"
    names.write_text("# no names\nzzz-no-such-nam[e]\n", encoding="utf-8")
    ok = _docs_check("--denylist", str(names))
    assert ok.returncode == 0 and "names NOT checked" not in ok.stdout, ok.stdout
    skipped = _docs_check("--skip-names")
    assert skipped.returncode == 0, skipped.stdout
    assert "names NOT checked" in skipped.stdout and "not a release pass" in skipped.stdout


def test_gate_plants_derive_their_source_from_the_pinned_image(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("plants_gate", HARNESS / "validate" / "plants" / "gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    # A development tree: no pinned image, so the placeholder.
    (wf / "pr-gate.yml").write_text("env:\n  HARNESS_IMAGE: ${{ inputs.harness-image || '' }} # harness-image\n", encoding="utf-8")
    assert gate.derive_source(tmp_path) == gate.PLACEHOLDER_SOURCE
    # A release commit: pin-image.sh wrote the real image; its owner/repo is what release.yml puts in SOURCE.
    pinned = "ghcr.io/some-owner/some-repo:9.9.9@sha256:" + "a" * 64
    (wf / "pr-gate.yml").write_text(f"env:\n  HARNESS_IMAGE: '{pinned}' # harness-image\n", encoding="utf-8")
    assert gate.derive_source(tmp_path) == "some-owner/some-repo"
    assert gate.derive_source(tmp_path, "other/explicit") == "other/explicit"
