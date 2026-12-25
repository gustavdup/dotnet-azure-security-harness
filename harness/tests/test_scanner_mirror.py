"""3.3.1 M: scanner images from the harness repo's ghcr.io mirror (Docker Hub rate limits).

The gate failed closed on every pull request when anonymous Docker Hub pulls hit the rate limit.
Each pinned Docker Hub image is copied, by digest, to ghcr.io/<owner>/<repo>/scanners/<tool>
(mirror-scanners.yml); setup-job.sh pulls that copy (3 tries) and falls back only to the Docker
Hub reference with the same digest, never to a tag.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import versions as V
from harnesslib.policy import PolicyError

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
IMAGES = HARNESS / "images"
WORKFLOWS = ROOT / ".github" / "workflows"
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
BASE = "ghcr.io/owner/harness/scanners"


# ---------------------------------------------------------------- reference resolution

def test_mirror_base_is_lowercase_and_refuses_odd_sources():
    assert V.mirror_base("Owner/Dotnet-Azure-Security-Harness") == "ghcr.io/owner/dotnet-azure-security-harness/scanners"
    assert V.mirror_base("") == ""
    for bad in ("owner", "owner/repo/extra", "own er/repo", "owner/repo\nX_IMAGE=evil", "-owner/repo"):
        with pytest.raises(PolicyError):
            V.mirror_base(bad)


def test_mirror_ref_keeps_tag_and_the_same_digest():
    pin = f"zricethezav/gitleaks:v8.30.1@{D1}"
    assert V.mirror_ref("gitleaks", pin, BASE) == f"{BASE}/gitleaks:v8.30.1@{D1}"


@pytest.mark.parametrize("pin", [
    "zricethezav/gitleaks:v8.30.1",                 # a tag only
    f"zricethezav/gitleaks@{D1}",                   # a digest without a tag
    "zricethezav/gitleaks:latest@sha256:abc",       # a short digest
    "",
])
def test_mirror_ref_refuses_a_pin_without_a_full_digest(pin):
    with pytest.raises(PolicyError):
        V.mirror_ref("gitleaks", pin, BASE)


def test_mcr_images_have_no_mirror():
    assert V.mirror_ref("azure-cli", f"mcr.microsoft.com/azure-cli:2.94.1@{D1}", BASE) is None


def test_fallback_only_to_the_same_digest():
    mirror = f"{BASE}/gitleaks:v8.30.1@{D1}"
    assert V.fallback_ref(mirror, f"zricethezav/gitleaks:v8.30.1@{D1}") == f"zricethezav/gitleaks:v8.30.1@{D1}"
    for hub in (f"zricethezav/gitleaks:v8.30.1@{D2}", "zricethezav/gitleaks:v8.30.1", "zricethezav/gitleaks:latest", ""):
        with pytest.raises(PolicyError):
            V.fallback_ref(mirror, hub)


def test_every_docker_hub_pin_has_a_mirror_target():
    pins = V.image_pins(IMAGES)
    rows = V.image_sources(IMAGES, BASE, None)
    want = {f"{d.parent.name.upper().replace('-', '_')}_IMAGE" for d in IMAGES.glob("*/Dockerfile")
            if pins[f"{d.parent.name.upper().replace('-', '_')}_IMAGE"].split("/", 1)[0] != "mcr.microsoft.com"}
    assert want and {r[0] for r in rows} == want
    assert "AZURE_CLI_IMAGE" not in {r[0] for r in rows}
    for var, hub, mirror in rows:
        tool = var[:-len("_IMAGE")].lower().replace("_", "-")
        assert hub == pins[var]
        assert mirror.startswith(f"{BASE}/{tool}:") and mirror.rpartition("@")[2] == hub.rpartition("@")[2], var


def _workflow_jobs():
    """(workflow, job id, runs setup-job.sh, scanner tools it runs) for every reusable-workflow job."""
    out = []
    dirs = {d.parent.name for d in IMAGES.glob("*/Dockerfile")}
    for f in sorted(WORKFLOWS.glob("*.yml")):
        wf = yaml.safe_load(f.read_text(encoding="utf-8"))
        for jid, body in (wf.get("jobs") or {}).items():
            text = yaml.safe_dump(body)
            used = {v[:-len("_IMAGE")].lower().replace("_", "-") for v in re.findall(r"\$\{?([A-Z][A-Z0-9_]*_IMAGE)\b", text)}
            out.append((f.name, jid, "setup-job.sh" in text, used & dirs))
    return out


def test_job_image_map_matches_the_workflows():
    seen: dict[str, set] = {}
    for wf, jid, setup, used in _workflow_jobs():
        if not setup:
            continue
        jobs = V.job_images(HARNESS)
        assert jid in jobs, f"{wf}: job {jid} runs setup-job.sh but is not in versions.JOB_IMAGES or config/job-images.yml"
        listed = set(jobs[jid]) | set(V.CENTRAL_JOB_IMAGES.get(jid, ()))
        assert listed == used, f"{wf}: job {jid} runs {sorted(used)}, JOB_IMAGES says {jobs[jid]}"
        assert seen.setdefault(jid, used) == used, f"job id {jid} runs different images in different workflows"


def test_image_sources_for_a_job_and_for_an_unknown_job():
    assert [r[0] for r in V.image_sources(IMAGES, BASE, "semgrep")] == ["SEMGREP_IMAGE"]
    assert V.image_sources(IMAGES, BASE, "verdict") == []
    assert len(V.image_sources(IMAGES, BASE, "not-a-job")) == len(V.image_sources(IMAGES, BASE, None))


def _cli(env_extra, home=HARNESS, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_"))}
    env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(home)}, **env_extra)
    return subprocess.run([sys.executable, "-P", "-m", "harnesslib", "image-sources", *args], env=env,
                          capture_output=True, text=True, cwd=str(home))


def test_cli_takes_the_harness_repo_from_source_not_from_the_product_repo(tmp_path):
    home = tmp_path / "harness"
    shutil.copytree(IMAGES, home / "images")
    (home / "VERSION").write_text("0.0.0\n")
    (home / "SOURCE").write_text("Owner/Harness\n")
    p = _cli({"GITHUB_REPOSITORY": "someone/product-app", "HARNESS_CENTRAL": "0", "GITHUB_JOB": "secrets"}, home)
    assert p.returncode == 0, p.stderr
    assert p.stdout.split()[2].startswith("ghcr.io/owner/harness/scanners/gitleaks:") and len(p.stdout.splitlines()) == 1


def test_cli_central_run_without_source_uses_this_repo(tmp_path):
    home = tmp_path / "harness"
    shutil.copytree(IMAGES, home / "images")
    p = _cli({"GITHUB_REPOSITORY": "Owner/Harness", "HARNESS_CENTRAL": "1", "GITHUB_JOB": "iac"}, home)
    assert p.returncode == 0 and p.stdout.split()[2].startswith("ghcr.io/owner/harness/scanners/checkov:"), p.stdout + p.stderr


def test_cli_product_run_without_source_prints_nothing(tmp_path):
    home = tmp_path / "harness"
    shutil.copytree(IMAGES, home / "images")
    p = _cli({"GITHUB_REPOSITORY": "someone/product-app", "HARNESS_CENTRAL": "0", "GITHUB_JOB": "iac"}, home)
    assert p.returncode == 0 and p.stdout == "" and "Docker Hub" in p.stderr


# ---------------------------------------------------------------- setup-job.sh: pull and fallback

PINS = (f"CHECKOV_IMAGE=bridgecrew/checkov:3.4.15@{D2}\n"
        f"GITLEAKS_IMAGE=zricethezav/gitleaks:v8.30.1@{D1}\n")
MIRROR = f"{BASE}/gitleaks:v8.30.1@{D1}"
HUB = f"zricethezav/gitleaks:v8.30.1@{D1}"


def _setup_job(tmp_path: Path, sources: str, failing: list[str], extra: dict | None = None):
    ws = tmp_path / "ws"
    ws.mkdir()
    genv = tmp_path / "env"
    genv.write_text("")
    stub = tmp_path / "bin"
    stub.mkdir()
    (tmp_path / "pins.txt").write_text(PINS)
    (tmp_path / "sources.txt").write_text(sources)
    (tmp_path / "fail.txt").write_text("".join(f + "\n" for f in failing))
    (stub / "python").write_text(
        "#!/bin/sh\ncase \"$*\" in\n"
        f"  *image-pins*) cat '{tmp_path}/pins.txt';;\n"
        f"  *image-sources*) cat '{tmp_path}/sources.txt';;\n"
        "esac\nexit 0\n")
    (stub / "docker").write_text(
        "#!/bin/sh\n"
        f"echo \"$*\" >> '{tmp_path}/docker.log'\n"
        f"[ \"$1\" != login ] || echo \"$DOCKER_CONFIG\" > '{tmp_path}/login-config'\n"
        "if [ \"$1\" = pull ]; then\n"
        "  for a in \"$@\"; do last=$a; done\n"
        f"  if grep -qxF \"$last\" '{tmp_path}/fail.txt'; then exit 1; fi\n"
        "fi\nexit 0\n")
    (stub / "sleep").write_text("#!/bin/sh\nexit 0\n")
    for f in ("python", "docker", "sleep"):
        (stub / f).chmod(0o755)
    env = {"PATH": f"{stub}:{os.environ['PATH']}", "HARNESS_HOME": str(HARNESS), "GITHUB_ENV": str(genv),
           "GITHUB_WORKSPACE": str(ws), "HOME": str(tmp_path), "GITHUB_JOB": "secrets", **(extra or {})}
    p = subprocess.run(["bash", str(HARNESS / "bin" / "setup-job.sh"), "--no-app"], env=env, capture_output=True, text=True)
    log = (tmp_path / "docker.log").read_text() if (tmp_path / "docker.log").exists() else ""
    return p, genv.read_text(), log


def _val(genv: str, name: str) -> str:
    vals = [ln.split("=", 1)[1] for ln in genv.splitlines() if ln.startswith(name + "=")]
    return vals[-1] if vals else ""


def test_setup_job_pulls_the_mirror_and_exports_it(tmp_path):
    p, genv, log = _setup_job(tmp_path, f"GITLEAKS_IMAGE {HUB} {MIRROR}\n", [])
    assert p.returncode == 0, p.stdout + p.stderr
    assert _val(genv, "GITLEAKS_IMAGE") == MIRROR
    assert _val(genv, "CHECKOV_IMAGE") == f"bridgecrew/checkov:3.4.15@{D2}", "an image this job does not run is left as pinned"
    assert "harness mirror" in p.stdout
    assert log.count("pull") == 1 and HUB not in log


def test_setup_job_retries_then_falls_back_to_the_same_digest_on_docker_hub(tmp_path):
    p, genv, log = _setup_job(tmp_path, f"GITLEAKS_IMAGE {HUB} {MIRROR}\n", [MIRROR])
    assert p.returncode == 0, p.stdout + p.stderr
    assert _val(genv, "GITLEAKS_IMAGE") == HUB
    assert log.count(f"pull -q {MIRROR}") == 3, log
    assert "::warning" in p.stdout and "Docker Hub" in p.stdout


def test_setup_job_logs_in_for_a_private_mirror_only_in_a_throwaway_config(tmp_path):
    p, genv, log = _setup_job(tmp_path, f"GITLEAKS_IMAGE {HUB} {MIRROR}\n", [MIRROR],
                              {"GH_TOKEN": "t", "GITHUB_ACTOR": "a"})
    assert "login ghcr.io" in log and log.count("login") == 3, log
    cfg = (tmp_path / "login-config").read_text().strip()
    assert cfg and not Path(cfg).exists(), "the Docker config with the job token is removed"
    assert not (tmp_path / ".docker").exists()


def test_setup_job_without_a_token_does_not_log_in(tmp_path):
    p, genv, log = _setup_job(tmp_path, f"GITLEAKS_IMAGE {HUB} {MIRROR}\n", [MIRROR])
    assert "login" not in log


@pytest.mark.parametrize("line", [
    f"GITLEAKS_IMAGE {HUB} {BASE}/gitleaks:v8.30.1@{D2}\n",          # mirror with another digest
    f"GITLEAKS_IMAGE zricethezav/gitleaks:v8.30.1 {MIRROR}\n",        # fallback to a tag
    f"GITLEAKS_IMAGE zricethezav/gitleaks:v8.30.2@{D1} {MIRROR}\n",   # not the pinned reference
    f"GITLEAKS_IMAGE {HUB} docker.io/evil/gitleaks:v8.30.1@{D1}\n",   # mirror not on ghcr.io
    f"PYTHONPATH {HUB} {MIRROR}\n",                                   # not a NAME_IMAGE
    f"GITLEAKS_IMAGE {HUB} {MIRROR} extra\n",
])
def test_setup_job_refuses_a_source_line_that_is_not_the_same_digest(tmp_path, line):
    p, genv, log = _setup_job(tmp_path, line, [])
    assert p.returncode == 3, p.stdout + p.stderr
    assert "::error" in p.stdout and "GITLEAKS_IMAGE" not in genv and "pull" not in log


def test_setup_job_when_neither_pulls_keeps_the_pinned_digest(tmp_path):
    p, genv, log = _setup_job(tmp_path, f"GITLEAKS_IMAGE {HUB} {MIRROR}\n", [MIRROR, HUB])
    assert p.returncode == 0 and _val(genv, "GITLEAKS_IMAGE") == HUB
    assert log.count(f"pull -q {HUB}") == 3


# ---------------------------------------------------------------- mirror-images.sh (copy, check)

def _mirror_images(tmp_path: Path, mode: str, on_ghcr: bytes | None, copy_gives: bytes):
    """Run mirror-images.sh with a stub skopeo: the registry is a folder of manifest files."""
    import hashlib
    pinned = b'{"schemaVersion":2,"manifests":[]}'
    digest = "sha256:" + hashlib.sha256(pinned).hexdigest()
    hub, mirror = f"zricethezav/gitleaks:v8.30.1@{digest}", f"{BASE}/gitleaks:v8.30.1@{digest}"
    reg = tmp_path / "reg"
    reg.mkdir()
    (reg / "copy-gives").write_bytes(copy_gives)
    if on_ghcr is not None:
        (reg / "dst").write_bytes(on_ghcr)
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "py").write_text(f"#!/bin/sh\necho 'GITLEAKS_IMAGE {hub} {mirror}'\n")
    (stub / "skopeo").write_text(
        "#!/bin/sh\n"
        f"echo \"$*\" >> '{tmp_path}/skopeo.log'\n"
        "case \"$1\" in\n"
        f"  inspect) [ -f '{reg}/dst' ] && cat '{reg}/dst' || exit 1;;\n"
        f"  copy) cp '{reg}/copy-gives' '{reg}/dst';;\n"
        "esac\nexit 0\n")
    for f in ("py", "skopeo"):
        (stub / f).chmod(0o755)
    env = {"PATH": f"{stub}:{os.environ['PATH']}", "HARNESS_PY": str(stub / "py"), "GH_TOKEN": "t",
           "GITHUB_ACTOR": "a", "GITHUB_REPOSITORY": "owner/harness", "HOME": str(tmp_path)}
    p = subprocess.run(["bash", str(HARNESS / "bin" / "mirror-images.sh"), mode], env=env, capture_output=True,
                       text=True, cwd=str(ROOT))
    log = (tmp_path / "skopeo.log").read_text()
    return p, log, pinned, hub, mirror


def test_mirror_copies_by_digest_and_checks_the_result(tmp_path):
    p, log, pinned, hub, mirror = _mirror_images(tmp_path, "copy", None, copy_gives=b'{"schemaVersion":2,"manifests":[]}')
    assert p.returncode == 0, p.stdout + p.stderr
    copy = next(ln for ln in log.splitlines() if ln.startswith("copy"))
    assert "--all --preserve-digests" in copy
    assert f"docker://docker.io/zricethezav/gitleaks@{hub.rpartition('@')[2]}" in copy, "source by digest only"
    assert copy.endswith(f"docker://{mirror.rpartition('@')[0]}"), "pushed under the upstream tag"


def test_mirror_fails_when_the_copy_does_not_have_the_pinned_digest(tmp_path):
    p, log, *_ = _mirror_images(tmp_path, "copy", None, copy_gives=b"something else")
    assert p.returncode == 1 and "::error" in p.stdout


def test_mirror_skips_a_pin_that_is_already_there(tmp_path):
    p, log, *_ = _mirror_images(tmp_path, "copy", b'{"schemaVersion":2,"manifests":[]}', copy_gives=b"x")
    assert p.returncode == 0 and "copy " not in log


@pytest.mark.parametrize("on_ghcr", [None, b"an older digest"])
def test_release_check_never_copies_and_fails_without_the_copy(tmp_path, on_ghcr):
    p, log, *_ = _mirror_images(tmp_path, "check", on_ghcr, copy_gives=b'{"schemaVersion":2,"manifests":[]}')
    assert p.returncode == 1 and "mirror-scanners.yml" in p.stdout and "copy " not in log


def test_release_check_passes_with_the_copy(tmp_path):
    p, log, *_ = _mirror_images(tmp_path, "check", b'{"schemaVersion":2,"manifests":[]}', copy_gives=b"")
    assert p.returncode == 0, p.stdout + p.stderr


# ---------------------------------------------------------------- the workflows

def test_mirror_workflow_is_main_only_with_packages_write_in_its_job_only():
    wf = yaml.safe_load((WORKFLOWS / "mirror-scanners.yml").read_text(encoding="utf-8"))
    on = wf.get("on") or wf.get(True)
    assert set(on) == {"push", "schedule", "workflow_dispatch"}
    assert on["push"]["branches"] == ["main"] and "harness/images/**" in on["push"]["paths"]
    assert wf["permissions"] == {}
    (job,) = wf["jobs"].values()
    assert job["permissions"] == {"contents": "read", "packages": "write"}
    # github.ref, not github.event.repository: a scheduled run's event has no repository object.
    assert job["if"].startswith("github.ref == 'refs/heads/main'") and "environment" not in job
    text = (WORKFLOWS / "mirror-scanners.yml").read_text(encoding="utf-8")
    assert "secrets." not in text and "mirror-images.sh copy" in text
    script = (HARNESS / "bin" / "mirror-images.sh").read_text(encoding="utf-8")
    assert "--preserve-digests" in script and "copy --all" in script, "a byte-for-byte copy of the whole index"


def test_release_build_checks_every_pin_is_mirrored_before_it_builds():
    wf = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    names = [s.get("name", "") for s in wf["jobs"]["build"]["steps"]]
    mirror = next(i for i, n in enumerate(names) if n.startswith("Scanner mirror"))
    assert mirror < next(i for i, n in enumerate(names) if n.startswith("Build and push"))
    assert "mirror-images.sh check" in wf["jobs"]["build"]["steps"][mirror]["run"]


def test_mirror_auth_file_starts_as_valid_json():
    """skopeo login fails on an empty auth file; the first live mirror run did (3.3.1)."""
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "bin" / "mirror-images.sh").read_text()
    mk = text.index('af=$(mktemp)')
    seed = text.index("printf '{}' > \"$af\"")
    login = text.index('skopeo login')
    assert mk < seed < login
