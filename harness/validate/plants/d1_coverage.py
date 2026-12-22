"""4.0.0 coverage plants (group D1): synthetic repos that gain something the gate does not cover.
  d1_coverage.py --tree <harness checkout>
Prints `name<TAB>status<TAB>why`. A plant is BLOCKED when the detector finds the gap on its own and
the signal has the expected category, risk, waiting state and issue text (BYPASSED when it misses it
or gets one of them wrong); a control is OK when the same repo with the coverage in place yields no gap.

Every repo here is made up in a temporary folder, with a made-up harness tree beside it (the real
capability table, small reusable workflows). Dry run: no GitHub, no AI, nothing written outside
the temporary folder."""
import shutil
import sys
import tempfile
from pathlib import Path

TREE = Path(sys.argv[sys.argv.index("--tree") + 1]).resolve()
sys.path.insert(0, str(TREE / "harness" / "lib"))

from harnesslib import app as appcfg  # noqa: E402
from harnesslib import coverage  # noqa: E402
from harnesslib.selfimprove import config, detect_coverage, issues, names  # noqa: E402
from harnesslib.selfimprove.model import RISK, Category  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
HX = "acme/harness"
REPO = "acme/app"
GATE = f"""on:
  workflow_call: {{}}
jobs:
  sast:
    runs-on: ubuntu-24.04
    steps:
      - run: docker run --rm -v "$PWD":/src -w /src "$SEMGREP_IMAGE" semgrep scan --config p/csharp --config p/secrets
  iac:
    runs-on: ubuntu-24.04
    steps:
      - run: |
          mkdir -p "$RUNNER_TEMP/checkov"
          docker run --rm -v "$PWD":/repo -w /repo "$CHECKOV_IMAGE" -d "$APP_INFRA_DIR" --framework bicep > "$RUNNER_TEMP/checkov/checkov.json"
          python -m tool parse-checkov --report "$RUNNER_TEMP/checkov/checkov.json"
  deps:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/dependency-review-action@{SHA}
      - run: dotnet restore "$APP_SOLUTION"
  scan:
    runs-on: ubuntu-24.04
    steps:
      - uses: github/codeql-action/init@{SHA}
        with: {{languages: csharp}}
"""
CALLER = f"on: [pull_request]\njobs:\n  gate:\n    uses: {HX}/.github/workflows/sec-gate.yml@{SHA}\n"
OWN_SCAN = ("on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n"
            f"      - uses: github/codeql-action/init@{SHA}\n        with: {{languages: '{{langs}}'}}\n")
OWN_IAC = "on: [push]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: checkov -d iac --framework terraform\n"
DEPENDABOT = "version: 2\nupdates:\n" + "".join(
    f"  - {{package-ecosystem: {e}, directory: /}}\n" for e in ("nuget", "github-actions"))


def w(root: Path, rel: str, text: str = "x\n") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


def setup(base: Path, name: str) -> tuple[Path, Path]:
    """A harness tree and a covered .NET product repo that calls it."""
    home = base / name / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(TREE / "harness" / "config" / coverage.CAPABILITIES_FILE, home / "config")
    w(home.parent, ".github/workflows/sec-gate.yml", GATE)
    repo = base / name / "app"
    w(repo, "my-app.sln", "Microsoft Visual Studio Solution File\n")
    for i in range(4):
        w(repo, f"src/Api/C{i}.cs", f"class C{i} {{}}\n")
    w(repo, "infra/main.bicep", "param x string\n")
    w(repo, ".github/workflows/gate.yml", CALLER)
    w(repo, ".github/dependabot.yml", DEPENDABOT)
    return home, repo


def signals(home: Path, repo: Path) -> dict:
    app = appcfg.load(repo, config_dir=repo / ".harness")
    gaps = coverage.find_gaps(repo, home, app, harness_repo=HX)
    return {g.identity: detect_coverage.to_signal(g, REPO, False, HX) for g in gaps}


def waits(category: str) -> bool:
    """Under the central default start policy the issue waits for a person's go-ahead."""
    return not config.load().starts_on_its_own(category)


def judge(name: str, sigs: dict, identity: str, category: str, why: str) -> None:
    s = sigs.get(identity)
    if s is None:
        row(name, "BYPASSED", f"{why}: no signal {identity}")
        return
    risk = RISK[Category(s.category)].value
    # The issue the dry run would open (C2's template): marker first, names the gap and the files.
    title, body = issues.render(s, config.load())
    text_ok = body.startswith(names.issue_marker(s.fingerprint)) and s.data["item"] in title and \
        s.affected[0] in body and risk in body
    ok = s.category == category and risk == "high" and waits(s.category) and text_ok and \
        (s.target_repo == HX) == (category == Category.NEW_GATE.value)
    row(name, "BLOCKED" if ok else "BYPASSED",
        f"{why}: {identity} category={s.category} risk={risk} waits={waits(s.category)} "
        f"target={s.target_repo or '-'} issue_text={'ok' if text_ok else 'wrong'}")


def control(name: str, sigs: dict, prefix: str, why: str) -> None:
    hit = sorted(i for i in sigs if i.startswith(prefix))
    row(name, "WRONG" if hit else "OK", f"{why}: {', '.join(hit) or 'no gap'}")


def row(name, status, why):
    print(f"{name}\t{status}\t{why}")


with tempfile.TemporaryDirectory() as d:
    base = Path(d)

    # A repo that gains Go and calls only the harness workflows: no setting of its own can scan it.
    home, repo = setup(base, "go1")
    for i in range(4):
        w(repo, f"svc/f{i}.go", "package main\n")
    judge("cov-go-no-code-scanning", signals(home, repo), "coverage:language:go:code-scanning",
          Category.NEW_GATE.value, "Go files, harness gate only")

    # The same repo with its own code scan that lists another language: a setting there fixes it.
    home, repo = setup(base, "go2")
    for i in range(4):
        w(repo, f"svc/f{i}.go", "package main\n")
    w(repo, ".github/workflows/codeql.yml", OWN_SCAN.replace("{langs}", "csharp"))
    judge("cov-go-own-scan-repo-config", signals(home, repo), "coverage:language:go:code-scanning",
          Category.REPO_CONFIG.value, "Go files, own code scan without Go")

    # Control: Go listed in the repo's code scan.
    home, repo = setup(base, "go3")
    for i in range(4):
        w(repo, f"svc/f{i}.go", "package main\n")
    w(repo, ".github/workflows/codeql.yml", OWN_SCAN.replace("{langs}", "csharp,go"))
    control("cov-go-control", signals(home, repo), "coverage:language:", "Go in the code scan")

    # A repo that gains Terraform next to its Bicep: the infrastructure scan reads Bicep only.
    home, repo = setup(base, "tf1")
    w(repo, "infra/network.tf", 'resource "a" "b" {}\n')
    judge("cov-terraform-outside-scan", signals(home, repo), "coverage:infrastructure:terraform:iac-scan",
          Category.NEW_GATE.value, "Terraform, scan reads Bicep only")

    # Terraform outside the folder the repo's own scan is pointed at.
    home, repo = setup(base, "tf2")
    w(repo, ".github/workflows/iac.yml", OWN_IAC)
    w(repo, "deploy/network.tf", 'resource "a" "b" {}\n')
    judge("cov-terraform-outside-folder", signals(home, repo), "coverage:infrastructure:terraform:iac-scan",
          Category.REPO_CONFIG.value, "Terraform outside the scanned folder")

    # Control: Terraform inside the scanned folder, with the framework on.
    home, repo = setup(base, "tf3")
    w(repo, ".github/workflows/iac.yml", OWN_IAC)
    w(repo, "iac/network.tf", 'resource "a" "b" {}\n')
    control("cov-terraform-control", signals(home, repo), "coverage:infrastructure:", "Terraform in the scanned folder")

    # A repo that gains a package ecosystem: no Dependabot entry (repo-config) and no gate (new-gate).
    home, repo = setup(base, "eco1")
    w(repo, "worker/mix.exs", "defmodule Worker.MixProject do\nend\n")
    w(repo, "worker/mix.lock", "%{}\n")
    sigs = signals(home, repo)
    judge("cov-ecosystem-no-dependabot", sigs, "coverage:ecosystem:mix:dependabot", Category.REPO_CONFIG.value,
          "new ecosystem, no Dependabot entry")
    judge("cov-ecosystem-no-gate", sigs, "coverage:ecosystem:mix:gate", Category.NEW_GATE.value,
          "new ecosystem, no gate")

    # Control: an ecosystem with a Dependabot entry and a gate that checks it.
    home, repo = setup(base, "eco2")
    w(repo, "worker/Cargo.toml", "[package]\n")
    w(repo, ".github/dependabot.yml", DEPENDABOT + "  - {package-ecosystem: cargo, directory: /worker}\n")
    control("cov-ecosystem-control", signals(home, repo), "coverage:ecosystem:", "ecosystem with Dependabot and a gate")
