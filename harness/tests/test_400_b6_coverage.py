"""4.0.0-beta.6 coverage follow-ups (#308, #310 and the sentinel corpus).

1. coverage-exclusions.yml entries may name the areas they apply to (`areas:`): infrastructure and
   entry-point join build-scope and ecosystem. An entry without `areas:` keeps build-scope and ecosystem.
2. The shipped list excludes the Checkov canary (infrastructure) and the sentinel scan corpus
   (entry-point), and nothing else of harness/azure or the basic-auth snippet.
3. code-scan-extra.yml scans the workflows with CodeQL `actions`, held for EST-07 by an agent-added.yml
   scans entry (its alerts upload as /language:actions, which scan-holds.yml cannot hold).
4. PR-07 in the harness repo also reads Checkov reports of the harness's own Bicep (harness/azure and
   the basic-auth snippet): findings and files Checkov cannot parse warn until a fixed date.
"""
from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest
import yaml

from harnesslib import agentadded
from harnesslib import app as appcfg
from harnesslib import coverage as cov
from harnesslib import scanners
from harnesslib.policy import PolicyError

HARNESS = Path(__file__).resolve().parents[1]
ROOT = HARNESS.parent
HX = "acme/harness"


def _w(root: Path, rel: str, text: str = "x\n") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _home(tmp_path: Path, exclusions: str | None = None) -> Path:
    home = tmp_path / "hx" / "harness"
    (home / "config").mkdir(parents=True)
    shutil.copy(HARNESS / "config" / cov.CAPABILITIES_FILE, home / "config" / cov.CAPABILITIES_FILE)
    if exclusions is not None:
        _w(home, f"config/{cov.EXCLUSIONS_FILE}", exclusions)
    return home


def _repo(tmp_path: Path) -> Path:
    """Bicep in three folders (no scan reads any), and a controller no test names in a corpus folder."""
    repo = tmp_path / "app"
    _w(repo, "App.sln", 'Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "Api", "src\\Api\\Api.csproj", "{1}"\n')
    _w(repo, "src/Api/Api.csproj", "<Project />\n")
    _w(repo, "deploy/main.bicep", "param a string\n")
    _w(repo, "kit/canary/public.bicep", "param a string\n")
    _w(repo, "kit/corpus/Corpus.csproj", "<Project />\n")
    _w(repo, "kit/corpus/OrdersAppService.cs", "public class OrdersAppService { }\n")
    _w(repo, ".harness/app.yml", "version: 1\nsolution: App.sln\n")
    return repo


def _inv(repo: Path, home: Path, central: bool = True):
    app = appcfg.load(repo, config_dir=repo / ".harness")
    return cov.inventory(repo, home, app, harness_repo=HX, central=central)


def _gap(rep, area: str):
    return [g for g in rep.gaps if g.area == area]


AREAS_EXCL = """version: 1
harness_repo:
  - path: "kit/canary/**"
    why: "a deliberate canary"
    areas: [infrastructure]
  - path: "kit/corpus/**"
    why: "scan test input"
    areas: [entry-point]
"""


# ------------------------------------------------------------------ 1. areas per entry


def test_an_entry_with_areas_leaves_its_paths_out_of_those_areas_in_the_harness_repo(tmp_path):
    home, repo = _home(tmp_path, AREAS_EXCL), _repo(tmp_path)
    central = _inv(repo, home, central=True)
    infra = _gap(central, "infrastructure")
    assert len(infra) == 1 and infra[0].paths == ["deploy/main.bicep"] and infra[0].count == 1
    assert _gap(central, "entry-point") == []
    # A product repo: the harness's list never applies.
    product = _inv(repo, home, central=False)
    assert sorted(_gap(product, "infrastructure")[0].paths) == ["deploy/main.bicep", "kit/canary/public.bicep"]
    assert [g.paths for g in _gap(product, "entry-point")] == [["kit/corpus/OrdersAppService.cs"]]


def test_an_entry_without_areas_keeps_build_scope_and_ecosystem_only(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n')
    rep = _inv(_repo(tmp_path), home)
    assert "kit/canary/public.bicep" in _gap(rep, "infrastructure")[0].paths
    assert [g.paths for g in _gap(rep, "entry-point")] == [["kit/corpus/OrdersAppService.cs"]]
    assert [(e.path, e.areas) for e in cov.load_exclusion_entries(home)] == [("kit/**", ("build-scope", "ecosystem"))]


def test_areas_apply_only_to_their_area(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n    areas: [entry-point]\n')
    rep = _inv(_repo(tmp_path), home)
    assert "kit/canary/public.bicep" in _gap(rep, "infrastructure")[0].paths
    assert _gap(rep, "entry-point") == []


def test_every_infrastructure_file_excluded_leaves_no_gap(tmp_path):
    home = _home(tmp_path, 'version: 1\nharness_repo:\n  - path: "**/*.bicep"\n    why: "x"\n    areas: [infrastructure]\n')
    assert _gap(_inv(_repo(tmp_path), home), "infrastructure") == []


@pytest.mark.parametrize("areas, why", [
    ("[language]", "areas must"), ("[pipeline]", "areas must"), ("[]", "areas must"), ("infrastructure", "areas must"),
    ("[infrastructure, infrastructure]", "listed twice"), ("[1]", "areas must"),
])
def test_bad_areas_are_refused(tmp_path, areas, why):
    home = _home(tmp_path, f'version: 1\nharness_repo:\n  - path: "kit/**"\n    why: "x"\n    areas: {areas}\n')
    with pytest.raises(PolicyError, match=why):
        cov.load_exclusions(home)


def test_load_exclusions_still_lists_every_pattern(tmp_path):
    assert cov.load_exclusions(_home(tmp_path, AREAS_EXCL)) == ["kit/canary/**", "kit/corpus/**"]


# ------------------------------------------------------------------ 2. the shipped list


def _shipped(area: str) -> list[str]:
    return [e.path for e in cov.load_exclusion_entries(HARNESS) if area in e.areas]


def test_the_shipped_list_excludes_the_canary_and_the_sentinel_corpus_only():
    infra, entry = _shipped("infrastructure"), _shipped("entry-point")
    canary = "harness/github/pr-gate/PR-07-checkov/canary/public-blob.bicep"
    assert any(cov.glob_match(canary, p) for p in infra)
    assert any(cov.glob_match("harness/validate/sentinel/scan-corpus/semgrep/AbpAuthorization.cs", p) for p in entry)
    for kept in ("harness/azure/core/results.bicep", "harness/azure/selfimprove/foundry.bicep",
                 "harness/github/pr-gate/PR-07-BASICAUTH-basic-auth-publishing/disable-basic-auth.bicep",
                 "fixture-app/infra/main.bicep"):
        assert not any(cov.glob_match(kept, p) for p in infra), kept
    # The existing entries keep their meaning.
    assert "harness/templates/**" in _shipped("build-scope") and "harness/templates/**" not in infra
