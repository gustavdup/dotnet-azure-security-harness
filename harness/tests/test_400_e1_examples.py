"""4.0.0 E1: the example integration tests carry the critical-path traits the coverage check reads,
and the app.yml snippet in their README is valid and points at files that exist."""
import re
from pathlib import Path

import yaml

from harnesslib import app as A

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "examples"
INTEGRATION = EXAMPLES / "integration-tests"
# The same shape as the coverage check's matcher: [Trait("Harness", "critical:<name>")].
TRAIT = re.compile(r"""\[Trait\(\s*["']Harness["']\s*,\s*["']critical:([^"']+)["']\s*\)\]""")


def _traits(path: Path) -> list:
    code = "\n".join(line for line in path.read_text().splitlines() if not line.lstrip().startswith("//"))
    return TRAIT.findall(code)


def _readme_critical_paths():
    text = (INTEGRATION / "README.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    snippets = [yaml.safe_load(re.sub(r"^ {3}", "", b, flags=re.M)) for b in blocks]
    found = [s["critical_paths"] for s in snippets if isinstance(s, dict) and "critical_paths" in s]
    assert len(found) == 1, "the README shows one critical_paths snippet"
    return A.critical_paths_from(found[0])


def test_every_example_test_class_carries_one_valid_critical_trait():
    tests = sorted(INTEGRATION.glob("*Tests.cs"))
    assert {p.stem for p in tests} >= {"SignInTests", "TenantResolutionTests", "DataAccessTests", "KeyApiTests"}
    names = []
    for p in tests:
        found = _traits(p)
        assert len(found) == 1, (p.name, found)
        assert A._PATH_NAME.match(found[0]), (p.name, found)
        names += found
    assert len(names) == len(set(names)), names


def test_the_readme_snippet_is_valid_app_yml_and_matches_the_examples():
    paths = _readme_critical_paths()
    by_name = {cp.name: cp for cp in paths}
    for p in INTEGRATION.glob("*Tests.cs"):
        (name,) = _traits(p)
        assert name in by_name, f"{p.name}: critical:{name} is not in the README snippet"
        assert by_name[name].example == f"examples/integration-tests/{p.name}", by_name[name]
    for cp in paths:
        assert (ROOT / cp.example).is_file(), cp.example


def test_the_template_example_path_exists():
    text = (ROOT / "harness" / "templates" / "settings" / "app.yml").read_text()
    examples = re.findall(r"example:\s*(examples/\S+)", text)
    assert examples, "the app.yml template names an example test"
    for e in examples:
        assert (ROOT / e).is_file(), e


def test_examples_hold_no_project_files_or_secret_literals():
    """The examples are models, not projects the harness repo builds; and no secret-shaped values."""
    for p in EXAMPLES.rglob("*"):
        if not p.is_file():
            continue
        assert p.suffix not in {".csproj", ".sln", ".slnx", ".props"} and not p.name.startswith("appsettings"), p
    for p in INTEGRATION.rglob("*"):
        if p.is_file():
            text = p.read_text()
            assert not re.search(r"\beyJ[A-Za-z0-9_-]{10,}", text), f"{p.name}: a literal token"
            assert not re.search(r"(?i)\b(?:password|pwd)=", text), f"{p.name}: a password in a connection string"
