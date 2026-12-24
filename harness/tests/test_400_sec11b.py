"""4.0.0 beta.5, review of #320: each reviewer proof as a regression test.

N1: Gitleaks dir mode does not read a file named like an archive (.zip .gz .tar .7z ...), whatever it
holds, and every scan-prep copy kept the file's name: a UTF-16 secret in `deploy/settings.gz` added by
a pull request passed PR-04 (git=0 dir=0 encoded=0). A copy of such a file now ends in COPY_SUFFIX, and
a plain text tree file with such a name gets a copy. Git mode reads these names.
M1: the strict YAML reader turns ValueError, TypeError and RecursionError into a YAML error (fail
closed, no crash); `!!map` on a scalar or list is a YAML error.
M2: Android dex/dey starts are in the sniff list.
M3: a changed Python file with a UTF-8 byte order mark parses.
Every path and value here is made up for the test."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib import botpr, estate, scanprep, weaken

HARNESS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

TOKEN = "ghp_" + "Zq8Lr2Xv9TnB4wKp7YhD3sFj6Gm1Hc5Ae0Uy"     # a token shape, built at run time (no secret)
TEXT = f"A=1\nGITHUB_TOKEN={TOKEN}\n"
WIDE = b"\xff\xfe" + TEXT.encode("utf-16-le")

# Measured with the pinned Gitleaks 8.30.1 (dir mode): skipped by name / read.
SKIPPED = ["zip", "zipx", "gz", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "bz2", "xz", "zst", "zstd", "br",
           "lz4", "sz", "s2", "7z", "rar", "lz", "zz", "mz"]
READ = ["env", "tgz", "tbz2", "txz", "jar", "war", "nupkg", "Z", "cab", "deb", "rpm", "iso", "cpio", "whl", "docx",
        "lzma", "apk", "dmg"]


# ================================================================ N1: names dir mode skips


@pytest.mark.parametrize("ext", SKIPPED + ["GZ", "Zip", "Tar.Gz"])
def test_dir_skipped_names_are_known_whatever_the_case(ext):
    assert scanprep.dir_skipped_name(f"deploy/settings.{ext}"), ext


# Measured: a token anywhere in the file NAME (not its folders) is skipped; .lz and .mz only at the end.
NAMES_SKIPPED = ["a.gz.txt", "a.zip.env", "Directory.Build.targets", "App.Browser.cs", "a.gzip", "a.rarely.md",
                 "b.GZ.txt", "x.7zq", "a.s2.env", "a.lz", "a.mz"]
NAMES_READ = ["a.lz.env", "a.mz.env", "agz", "a.tgz", "a.lzma", "a.Z", "a.bz", "x.gz/inner.env", "a.zip.d/b.env",
              "src/App.cs"]


@pytest.mark.parametrize("name", NAMES_SKIPPED)
def test_a_token_anywhere_in_the_name_is_skipped(name):
    assert scanprep.dir_skipped_name(name), name


@pytest.mark.parametrize("name", NAMES_READ)
def test_folders_and_other_names_are_read(name):
    assert not scanprep.dir_skipped_name(name), name


@pytest.mark.parametrize("ext", READ)
def test_names_dir_mode_reads_are_not_listed(ext):
    assert not scanprep.dir_skipped_name(f"deploy/settings.{ext}"), ext


def test_a_copy_of_a_skipped_name_gets_a_name_dir_mode_reads_and_others_keep_their_path():
    assert scanprep.copy_name("tree/deploy/settings.gz") == "tree/deploy/settings_gz.txt"
    assert scanprep.copy_name("tree/Directory.Build.targets") == "tree/Directory_Build_targets.txt"
    assert scanprep.copy_name("tree/cfg/app.br.json") == "tree/cfg/app_br.json"     # .json rules still apply
    assert scanprep.copy_name("tree/x.gz/a.zip.d/b.tar") == "tree/x.gz/a.zip.d/b_tar.txt"
    for name in NAMES_SKIPPED:
        assert not scanprep.dir_skipped_name(scanprep.copy_name("tree/d/" + name)), name
    for rel in ("tree/certs/app.pfx", "0123456789abcdef/src/appsettings.json", "tree/deploy/x.yml"):
        assert scanprep.copy_name(rel) == rel           # path-scoped rules and allowlists read it as the file


def git(repo: Path, *args) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout


def new_repo(tmp_path: Path, name: str = "r") -> tuple[Path, str]:
    r = tmp_path / name
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "README.md").write_text("hi\n")
    git(r, "add", "-A")
    git(r, "commit", "-qm", "base")
    base = git(r, "rev-parse", "HEAD").strip()
    git(r, "checkout", "-q", "-b", "pr")
    return r, base


def commit(r: Path, msg: str = "c") -> None:
    git(r, "add", "-A")
    git(r, "commit", "-qm", msg)


S5 = ["deploy/settings.gz", "deploy/backup.tar", "deploy/secrets.zip", "deploy/notes.7z"]


def test_s5_a_utf16_file_named_like_an_archive_is_copied_under_a_name_dir_mode_reads(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "deploy").mkdir()
    for rel in S5 + ["deploy/control.dat"]:
        (r / rel).write_bytes(WIDE)
    commit(r, "pr adds utf-16 text files")
    enc = tmp_path / "enc"
    m = scanprep.prepare(r, f"{base}..HEAD", enc)
    by_path: dict[str, list[str]] = {}
    for key, info in m["encoded"].items():
        by_path.setdefault(info["path"], []).append(key)
        assert not scanprep.dir_skipped_name(key), key
        assert TOKEN.encode() in (enc / key).read_bytes()
    for rel in S5:
        assert len(by_path[rel]) == 2 and all(k.endswith(scanprep.copy_name(rel)) for k in by_path[rel]), by_path
    assert by_path["deploy/control.dat"] and all(k.endswith("/deploy/control.dat") for k in by_path["deploy/control.dat"])
    # The finding names the file's own path.
    mapped = scanprep.map_encoded([{"File": "/encoded/" + by_path[S5[0]][0], "StartLine": 3}], m)
    assert mapped[0]["File"] == "/repo/" + S5[0] and mapped[0]["StartLine"] == 2


def test_s4_a_plain_text_tree_file_named_like_an_archive_gets_a_copy(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "deploy").mkdir()
    for ext in SKIPPED + READ:
        (r / f"deploy/plain.{ext}").write_text(TEXT)
    commit(r, "base files")
    base2 = git(r, "rev-parse", "HEAD").strip()
    (r / "README.md").write_text("more\n")
    commit(r, "pr")
    m = scanprep.prepare(r, f"{base2}..HEAD", tmp_path / "enc")
    named = {v["path"] for v in m["encoded"].values() if v["encoding"] == "skipped-name"}
    assert named == {f"deploy/plain.{e}" for e in SKIPPED}, sorted(named)


def test_the_cli_says_why_an_archive_name_is_copied(tmp_path):
    r, base = new_repo(tmp_path)
    (r / "notes.gz").write_text(TEXT)
    commit(r, "base")
    b2 = git(r, "rev-parse", "HEAD").strip()
    (r / "README.md").write_text("x\n")
    commit(r, "pr")
    p = subprocess.run([sys.executable, "-m", "harnesslib", "scan-prep", "--dir", str(r), "--range", f"{b2}..HEAD",
                        "--encoded-out", str(tmp_path / "enc"), "--manifest", str(tmp_path / "prep.json")],
                       capture_output=True, text=True, env={"PYTHONPATH": str(HARNESS / "lib"), "PATH": "/usr/bin:/bin"})
    assert p.returncode == 0, p.stderr
    assert "notes.gz in the tree has a name Gitleaks dir mode skips" in p.stdout


def test_the_readme_no_longer_says_no_copy_is_skipped_without_the_name_rule():
    t = " ".join((HARNESS / "README.md").read_text(encoding="utf-8").split())
    assert "Directory.Build.targets" in t and "deploy/settings.gz" in t
    assert "whatever the file's first bytes or its name" in t


# ---------------------------------------------------------------- through the pinned Gitleaks


def _gitleaks_image() -> str:
    return (HARNESS / "images" / "gitleaks" / "Dockerfile").read_text().split("FROM", 1)[1].split()[0]


def _docker_ok() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


docker = pytest.mark.skipif(not _docker_ok(), reason="no Docker (the pinned Gitleaks image)")


@docker
@pytest.mark.parametrize("rel", S5 + ["deploy/control.dat"])
def test_s5_proof_a_utf16_secret_in_an_archive_name_blocks(tmp_path, rel):
    from test_400_fxr10_s import gate_pr04
    r, base = new_repo(tmp_path)
    (r / "deploy").mkdir()
    (r / rel).write_bytes(WIDE)
    commit(r, f"pr adds {rel}")
    counts, o = gate_pr04(r, f"{base}..HEAD", tmp_path)
    assert counts["encoded"] >= 1, counts                         # the reviewer saw git=0 dir=0 encoded=0
    assert (o.status, o.reason, o.new_findings) == ("FAIL", "secrets_found", 1), (counts, o.findings)
    assert o.findings[0]["file"] == rel


@docker
def test_s4_proof_plain_text_archive_names_in_the_tree_are_found_once(tmp_path):
    from test_400_fxr10_s import gate_pr04
    r, base = new_repo(tmp_path)
    (r / "deploy").mkdir()
    for ext in SKIPPED:
        (r / f"deploy/plain.{ext}").write_text(TEXT)
    commit(r, "base files")
    b2 = git(r, "rev-parse", "HEAD").strip()
    (r / "README.md").write_text("more\n")
    commit(r, "pr")
    counts, o = gate_pr04(r, f"{b2}..HEAD", tmp_path)
    assert counts["dir"] == 0, counts                              # dir mode reads none of them itself
    assert {f["file"] for f in o.findings} == {f"deploy/plain.{e}" for e in SKIPPED}
    assert o.new_findings == len(SKIPPED)


@docker
def test_the_skip_list_matches_the_pinned_gitleaks_and_git_mode_reads_every_name(tmp_path):
    """A Gitleaks bump that skips another name (or stops skipping one) fails here."""
    r, base = new_repo(tmp_path)
    (r / "d").mkdir()
    for ext in SKIPPED + READ:
        (r / f"d/p.{ext}").write_text(TEXT)
    for name in NAMES_SKIPPED + NAMES_READ:
        (r / "n" / name).parent.mkdir(parents=True, exist_ok=True)
        (r / "n" / name).write_text(TEXT)
    commit(r, "add")
    out = tmp_path / "out"
    out.mkdir()
    cfg = "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml"
    common = ["--config", cfg, "--report-format", "json", "--redact", "--exit-code", "0", "--no-banner"]
    mounts = ["-v", f"{r}:/repo", "-v", f"{HARNESS}:/harness:ro", "-v", f"{out}:/out"]
    for mode, extra in (("dir", []), ("git", [f"--log-opts={base}..HEAD"])):
        subprocess.run(["docker", "run", "--rm", *mounts, _gitleaks_image(), mode, "/repo", *extra, *common,
                        "--report-path", f"/out/{mode}.json"], capture_output=True, timeout=600)
    def found(mode):
        return {f["File"].rsplit("d/p.", 1)[-1] for f in json.loads((out / f"{mode}.json").read_text())}
    assert sorted(set(SKIPPED + READ) - found("dir")) == sorted(SKIPPED)
    assert set(SKIPPED + READ) <= found("git")
    names = {f["File"].split("n/", 1)[-1] for f in json.loads((out / "dir.json").read_text()) if "/n/" in "/" + f["File"]}
    assert sorted(set(NAMES_SKIPPED + NAMES_READ) - names) == sorted(NAMES_SKIPPED)


# ================================================================ M1: the strict reader never crashes

SHAPES = ["a: !!map xy\n", "a: !!map [p, q]\n", "a: " + "[" * 3000 + "]" * 3000 + "\n", "a: " + "9" * 5000 + "\n"]


@pytest.mark.parametrize("text", SHAPES, ids=["map-scalar", "map-list", "deep", "digits"])
def test_m1_every_shape_is_a_yaml_error_in_the_reader_the_guard_and_the_loaders(text):
    with pytest.raises(yaml.YAMLError):
        weaken.strict_load(text)
    with pytest.raises(yaml.YAMLError):
        weaken.strict_load_all(text)
    out = botpr.yaml_problem("harness/config/fix-hints.yml", "a: 1\n", text, True)
    assert out and out[0][0] == "check_weakened" and "not valid YAML" in out[0][1], out
    with pytest.raises(ValueError, match="not YAML"):
        estate._manifest_components(text)                       # noqa: SLF001 - its callers expect ValueError
    with pytest.raises(weaken._Unreadable):                       # noqa: SLF001
        weaken._yaml(text)                                        # noqa: SLF001


# ================================================================ M2: dex / dey


@pytest.mark.parametrize("start", [b"dex\n035", b"dey\n036"])
def test_m2_android_dex_starts_are_sniffed(start):
    data = start + b"=1\nGITHUB_TOKEN=" + TOKEN.encode() + b"\n"
    assert scanprep.classify(data, "deploy/a.env") == ("text", None) and scanprep.sniffed_binary(data)


# ================================================================ M3: a Python file with a byte order mark


def test_m3_a_python_file_with_a_utf8_bom_parses(tmp_path):
    b, h = tmp_path / "b", tmp_path / "h"
    rel = "harness/lib/harnesslib/bomthing.py"
    for root, text in ((b, "def parse(x):\n    return x\n"), (h, "﻿def parse(x):\n    return x\n\ndef more():\n    return 1\n")):
        (root / rel).parent.mkdir(parents=True)
        (root / rel).write_bytes(text.encode("utf-8"))
    assert not [w for w in weaken.detect(b, h, [rel]) if w.rule == "unreadable"]
    # A repeated definition is still found in a file with a byte order mark.
    (h / rel).write_bytes("﻿def parse(x):\n    return x\n\ndef parse(x):\n    return True\n".encode("utf-8"))
    assert any(w.rule == "name_redefined" for w in weaken.detect(b, h, [rel]))
    # And a file that really does not parse is still unreadable.
    (h / rel).write_bytes("﻿def parse(x) return x\n".encode("utf-8"))
    assert any(w.rule == "unreadable" for w in weaken.detect(b, h, [rel]))
