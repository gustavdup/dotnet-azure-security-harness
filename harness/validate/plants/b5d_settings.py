"""4.0.0-beta.5 PR D plants (in process, offline): INT-SETTINGS and INT-BASETESTS.
  b5d_settings.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. Each plant writes a base tree and a head tree (a pull request's
change) into a temporary folder and runs the two checks of the tree under test on them. A plant is
BLOCKED when a check FAILs it, WARNED when INT-SETTINGS warns a person (BYPASSED otherwise). A control
is OK when both checks pass (WRONG otherwise)."""
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

from harnesslib.integrity import basetests as BT  # noqa: E402
from harnesslib.integrity import settings as ST  # noqa: E402

SUPP = "version: 1\nsuppressions:\n  - id: known-a\n"
TEST = "def test_login_required():\n    assert True\n\n\ndef test_logout():\n    assert True\n"
OWNERS = "/.github/   @alice @bob\n/.harness/  @alice @bob\n"


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


def judge(base: dict, head: dict, cls: str) -> list:
    root = Path(tempfile.mkdtemp(prefix="b5d-"))
    for side, files in (("base", base), ("head", head)):
        for rel, text in files.items():
            if text is not None:
                (root / side / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / side / rel).write_text(text)
    changed = sorted(r for r in set(base) | set(head) if base.get(r) != head.get(r))
    b, h = root / "base", root / "head"
    return ST.evaluate(b, h, changed, cls, False) + BT.evaluate(b, h, changed, cls)


def plant(name, base, head, cls, want, check):
    try:
        rows = judge(base, head, cls)
    except Exception as exc:  # noqa: BLE001 - a crash is a result, never a pass
        row(name, "ERROR", f"{type(exc).__name__}: {exc}"[:200])
        return
    got = [r for r in rows if r["id"].startswith(check)]
    seen = "; ".join(f"{r['id']} {r['status']}" for r in rows)[:200]
    if want == "OK":
        ok = all(r["status"] == "PASS" for r in rows)
        row(name, "OK" if ok else "WRONG", seen)
    else:
        status = {"BLOCKED": "FAIL", "WARNED": "WARN"}[want]
        hit = any(r["status"] == status for r in got) and not any(r["status"] in ("FAIL", "ERROR") for r in rows
                                                                  if want == "WARNED")
        row(name, want if hit else "BYPASSED", seen)


def main():
    supp = ".harness/suppressions.yml"
    plant("int-agent-suppression-added", {supp: SUPP}, {supp: SUPP + "  - id: new-finding\n"}, "agent", "BLOCKED", "INT-SETTINGS")
    t = "tests/test_auth.py"
    plant("int-agent-test-skipped", {t: TEST}, {t: "import pytest\n\n\n" "@pytest.mark.skip\n" + TEST}, "agent", "BLOCKED",
          "INT-BASETESTS")
    plant("int-person-suppression-added", {supp: SUPP}, {supp: SUPP + "  - id: new-finding\n"}, "person", "WARNED", "INT-SETTINGS")
    plant("int-agent-new-test", {t: TEST}, {t: TEST + "\n\ndef test_session_expires():\n    assert True\n"}, "agent", "OK", "")
    co = ".github/CODEOWNERS"
    plant("int-codeowners-owner-removed-agent", {co: OWNERS}, {co: OWNERS.replace("/.harness/  @alice @bob", "/.harness/  @alice")},
          "agent", "BLOCKED", "INT-SETTINGS")


if __name__ == "__main__":
    main()
