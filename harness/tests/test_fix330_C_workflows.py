"""fix-330 I6, M9, M5: the release and auto-merge workflows keep their safety properties."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WF = ROOT / ".github" / "workflows"


def _load(name):
    text = (WF / name).read_text()
    return text, yaml.safe_load(text)


def _runs(job):
    return "\n".join(str(s.get("run", "")) for s in job.get("steps", []))


def test_release_jobs_run_on_main_in_the_approval_environment():
    _, doc = _load("release.yml")
    assert set(doc["jobs"]) == {"build", "publish"}
    for name, job in doc["jobs"].items():
        assert job["environment"] == "harness-release", name          # M9: a reviewer approves each run
        assert "github.ref == 'refs/heads/main'" in job["if"], name
    assert doc["permissions"] == {}
    assert doc["concurrency"]["cancel-in-progress"] is False


def test_release_never_makes_or_moves_a_tag():
    text, doc = _load("release.yml")
    runs = "\n".join(_runs(j) for j in doc["jobs"].values())
    # Commands only: the build summary prints the owner's step-3 commands with echo.
    commands = "\n".join(ln for ln in runs.splitlines() if not ln.strip().startswith("echo "))
    assert not re.search(r"\bgit\s+(tag|push)\b", commands)
    assert "git push origin v" in runs                                 # the summary tells the owner
    assert "gh release create" in runs and "--verify-tag" in runs    # the owner's tag must exist
    assert "/git/refs" not in runs and "git/tags" not in runs


def test_build_preflights_before_pushing_and_attests():
    _, doc = _load("release.yml")
    steps = doc["jobs"]["build"]["steps"]
    names = [s.get("name", s.get("uses", "")) for s in steps]
    runs = [str(s.get("run", "")) for s in steps]
    pre = next(i for i, r in enumerate(runs) if "releasecheck preflight" in r)
    push = next(i for i, r in enumerate(runs) if "docker push" in r)
    assert pre < push, names
    attest = [s for s in steps if str(s.get("uses", "")).startswith("actions/attest@")]
    assert len(attest) == 2 and any("sbom-path" in s["with"] for s in attest)
    for s in attest:
        assert re.match(r"^actions/attest@[0-9a-f]{40}$", s["uses"])
        assert s["if"] == "steps.cfg.outputs.attestation == 'required'"
        assert s["with"]["subject-digest"] == "${{ steps.push.outputs.digest }}"
    perms = doc["jobs"]["build"]["permissions"]
    assert perms["id-token"] == "write" and perms["attestations"] == "write" and perms["contents"] == "read"
    upload = next(s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert upload["with"]["name"] == "release-image-${{ inputs.version }}"


def test_release_syft_is_the_dockerfile_pin(tmp_path):
    """The release reads Syft from harness/images/syft/Dockerfile (Dependabot's docker job), never a
    digest of its own: run the pin step and compare with versions.image_pins."""
    import os
    import subprocess

    from harnesslib import versions
    text, doc = _load("release.yml")
    assert not re.search(r"@sha256:[0-9a-f]{64}", text)              # no image digest written in the workflow
    step = next(s for s in doc["jobs"]["build"]["steps"] if s.get("id") == "syft")
    out = tmp_path / "out"
    r = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=ROOT, capture_output=True, text=True,
                       env={**os.environ, "GITHUB_OUTPUT": str(out)})
    assert r.returncode == 0, r.stderr
    ref = out.read_text().strip().removeprefix("image=")
    assert ref == versions.image_pins(ROOT / "harness" / "images")["SYFT_IMAGE"]
    sbom = next(s for s in doc["jobs"]["build"]["steps"] if s.get("name", "").startswith("SBOM"))
    # 3.3.1 M: the ghcr.io copy of that pin (same digest), else Docker Hub by the same digest.
    assert sbom["env"]["SYFT_IMAGE"] == "${{ steps.syftpull.outputs.image }}"
    pull = next(s for s in doc["jobs"]["build"]["steps"] if s.get("id") == "syftpull")
    assert pull["env"]["REF"] == "${{ steps.syft.outputs.image }}" and "image-sources" in pull["run"]
    assert "--network none" in sbom["run"] and "docker.sock" not in sbom["run"]
    assert "components | length" in sbom["run"]                     # an empty SBOM fails


def test_release_syft_pin_step_refuses_a_bad_dockerfile(tmp_path):
    import os
    import subprocess
    _, doc = _load("release.yml")
    step = next(s for s in doc["jobs"]["build"]["steps"] if s.get("id") == "syft")
    (tmp_path / "harness" / "images" / "syft").mkdir(parents=True)
    for bad in ("FROM anchore/syft:v1.57.2\n", "FROM evil/syft:v1@sha256:" + "a" * 64 + "\n"):
        (tmp_path / "harness" / "images" / "syft" / "Dockerfile").write_text(bad)
        r = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=tmp_path, capture_output=True, text=True,
                           env={**os.environ, "GITHUB_OUTPUT": str(tmp_path / "o")})
        assert r.returncode != 0


def test_publish_verifies_the_tag_before_the_release():
    _, doc = _load("release.yml")
    job = doc["jobs"]["publish"]
    runs = [str(s.get("run", "")) for s in job["steps"]]
    ver = next(i for i, r in enumerate(runs) if "releasecheck verify" in r)
    rel = next(i for i, r in enumerate(runs) if "gh release create" in r)
    assert ver < rel
    assert job["permissions"]["contents"] == "write" and "packages" in job["permissions"]
    assert "packages: write" not in yaml.safe_dump(job["permissions"])


def test_python_runs_with_safe_path():
    _, doc = _load("release.yml")
    matched = 0
    for job in doc["jobs"].values():
        for line in _runs(job).splitlines():
            if re.search(r"python\S*\s+-m\s+harnesslib", line) or "-m harnesslib" in line:
                matched += 1
                assert " -P " in line or "PYTHONSAFEPATH" in line, line
    # T3: preflight, config, tag-image, verify (publish) and the printed verify of step 3.
    assert matched >= 5, matched


def test_automerge_disarms_after_a_persons_push():
    _, doc = _load("dependabot-auto-merge.yml")
    job = doc["jobs"]["disarm"]
    assert "github.actor != 'dependabot[bot]'" in job["if"]
    assert "github.event.pull_request.user.login == 'dependabot[bot]'" in job["if"]
    assert "gh pr merge --disable-auto" in _runs(job)
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    merge = doc["jobs"]["merge"]
    decide = next(s for s in merge["steps"] if s.get("id") == "decide")
    assert '--pr "$NUMBER"' in decide["run"]
    off = [s for s in merge["steps"] if "--disable-auto" in str(s.get("run", ""))]
    # 3.3.1 R2-331-6; 4.0.0-beta.5 MF2: also when the pull request changes a workflow
    assert off and off[0]["if"] == "always() && (steps.decide.outputs.allow != 'true' || steps.workflows.outputs.ok != 'true')"
