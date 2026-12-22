"""3.4.1: the harness repo's name is a property of the release, never of the code.

The release build writes the repo it was built from into harness/SOURCE (release.yml), and WF-01,
the scanner mirror and the release checks read it from there. A renamed harness repo or another
organisation's copy must work without a code edit, so no code or template may name the repo.
Docs, the CHANGELOG, the guide page and tests or plants that use the name as example data may.
"""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMES = re.compile(r"dotnet-(?:azure-)?security-harness", re.I)

# Allowed: text for people (examples), and test data that stands for "some harness source".
ALLOWED_PREFIXES = (
    "harness/tests/",
    "harness/github/repo-baseline/tests/",
    "harness/github/advisory-watch/tests/",
    "harness/validate/plants/",
    "harness/setup-guide/",          # journey.json (copy-paste examples) and the generated page
)


def _allowed(path: str) -> bool:
    return path.endswith(".md") or path.startswith(ALLOWED_PREFIXES)


def _tracked() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def test_no_code_or_template_names_the_harness_repo():
    found = []
    for rel in _tracked():
        if _allowed(rel):
            continue
        f = ROOT / rel
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if NAMES.search(line):
                found.append(f"{rel}:{n}")
    assert not found, ("the harness repo name is written in code; read it from harness/SOURCE "
                       "(harnesslib.paths.source) or use the placeholder OWNER/HARNESS: " + ", ".join(found))


def test_the_caller_templates_use_the_placeholder():
    for f in sorted((ROOT / "harness" / "templates" / "caller").glob("*.yml")):
        uses = [l for l in f.read_text().splitlines() if l.strip().startswith("uses:")]
        assert uses and all("OWNER/HARNESS/.github/workflows/" in l for l in uses), f.name


def test_the_release_records_its_own_repo():
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert 'echo "$GITHUB_REPOSITORY" > harness/SOURCE' in wf
    assert 'image="ghcr.io/${GITHUB_REPOSITORY,,}"' in wf
