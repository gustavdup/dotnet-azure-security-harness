"""The local secret hook (harness/templates/githooks): pre-commit, the MSBuild snippet that turns it on,
and harness/bin/install-hooks.sh (harness/README.md#local-secret-hook).

The hook runs against a stub `gitleaks` on PATH (finding, clean, tool error, too old, broken, a git
command it cannot drive, missing), so
these tests need neither Gitleaks nor a network. With a real Gitleaks on PATH one more test runs the
harness's PR-04 config on a staged secret. The MSBuild tests need `dotnet` (GitHub's ubuntu runners
have it) and are skipped without it."""
from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TPL = ROOT / "harness" / "templates" / "githooks"
HOOK = TPL / "pre-commit"
TARGETS = TPL / "githooks.targets"
INSTALL = ROOT / "harness" / "bin" / "install-hooks.sh"
PR04_CONFIG = ROOT / "harness" / "github" / "pr-gate" / "PR-04-gitleaks" / "gitleaks.toml"
SH = shutil.which("sh") or "/bin/sh"

# A stub gitleaks: records its arguments, then behaves as STUB_MODE says. A finding is printed the
# way `gitleaks --redact --verbose` prints one, and exits with the --exit-code it was given.
STUB = r'''#!/bin/sh
printf '%s\n' "$*" >> "$STUB_LOG"
if [ "$1" = "version" ]; then
  [ "$STUB_MODE" = broken ] && { echo "exec format error" >&2; exit 126; }
  echo "${STUB_VERSION:-v8.30.1}"; exit 0
fi
if [ "$1" = "git" ] && [ "$2" = "--help" ]; then
  [ "$STUB_MODE" = old ] && exit 1
  [ "$STUB_MODE" = nogit ] && { echo "Usage: gitleaks git [flags]"; exit 0; }
  printf '      --pre-commit        scan using git diff\n      --staged            scan staged commits\n'; exit 0
fi
code=1
while [ $# -gt 0 ]; do [ "$1" = "--exit-code" ] && code="$2"; shift; done
case "$STUB_MODE" in
  finding) printf 'Finding:     SecurityKey (value REDACTED)\nSecret:      REDACTED\nRuleID:      abp-jwt-security-key\nFile:        appsettings.json\nLine:        2\n'; exit "$code" ;;
  error) echo "FTL unable to load config" >&2; exit 1 ;;
  *) exit 0 ;;
esac
'''


def _clean_env(**extra) -> dict:
    """No CI variables and no global or system git config: the test decides everything."""
    env = {k: v for k, v in os.environ.items() if k not in ("CI", "GITHUB_ACTIONS", "TF_BUILD", "HARNESS_GITLEAKS",
                                                            "HARNESS_GITLEAKS_CONFIG", "HARNESS_SKIP_SECRET_HOOK")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    env.update(extra)
    return env


def _git(repo: Path, *args, env=None):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env)


@pytest.fixture
def repo(tmp_path):
    """A git repo with the hook installed in .githooks/ and its own empty global git config."""
    gcfg = tmp_path / "gitconfig"
    gcfg.write_text("")
    env = _clean_env(GIT_CONFIG_GLOBAL=str(gcfg))
    r = tmp_path / "app"
    r.mkdir()
    _git(r, "init", "-q", env=env)
    # 4.0.0-beta.5: the hook's gitleaks.toml is the merged file install-hooks.sh writes (the gate's
    # config extends the vendored default rules by a /harness path a local Gitleaks cannot open).
    p = subprocess.run([SH, str(INSTALL), "--target", str(r), "--no-enable"], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    assert (r / ".githooks" / "pre-commit").read_bytes() == HOOK.read_bytes()
    return r, env


def _stub(tmp_path: Path, mode: str) -> tuple[Path, Path]:
    bindir = tmp_path / "stubbin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "gitleaks"
    stub.write_text(STUB)
    stub.chmod(0o755)
    return bindir, tmp_path / f"stub-{mode}.log"


def _run_hook(r: Path, env: dict, path_prefix: Path | None, **extra):
    path = os.pathsep.join(([str(path_prefix)] if path_prefix else []) + ["/usr/bin", "/bin"])
    return subprocess.run([SH, ".githooks/pre-commit"], cwd=r, capture_output=True, text=True, env={**env, "PATH": path, **extra})


# --------------------------------------------------------------------------- the hook


def test_finding_blocks_the_commit_with_file_line_and_rule(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "finding")
    p = _run_hook(r, env, bindir, STUB_MODE="finding", STUB_LOG=str(log))
    assert p.returncode == 1, p.stderr
    out = p.stdout + p.stderr
    assert "COMMIT BLOCKED" in out and "appsettings.json" in out and "abp-jwt-security-key" in out and "Line:" in out
    assert "--no-verify" in out
    scan = [ln for ln in log.read_text().splitlines() if ln.startswith("git --pre-commit")][0]
    # Staged changes only, the PR-04 rules, redacted, and the gate's no-exception flags.
    for flag in ("--pre-commit", "--staged", "--redact", "--ignore-gitleaks-allow", "--gitleaks-ignore-path",
                 "--exit-code 42", f"--config {r / '.githooks' / 'gitleaks.toml'}"):
        assert flag in scan, (flag, scan)


def test_clean_staged_changes_pass_quietly(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "clean")
    p = _run_hook(r, env, bindir, STUB_MODE="clean", STUB_LOG=str(log))
    assert p.returncode == 0 and "BLOCKED" not in p.stderr


def test_no_gitleaks_prints_how_to_install_and_lets_the_commit_through(repo):
    r, env = repo
    p = _run_hook(r, env, None)
    assert p.returncode == 0
    for hint in ("not installed", "brew install gitleaks", "winget install", "docker run", "pull request gate"):
        assert hint in p.stderr, hint


def test_old_gitleaks_or_a_tool_error_never_blocks(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "x")
    old = _run_hook(r, env, bindir, STUB_MODE="old", STUB_LOG=str(log), STUB_VERSION="v8.24.3")
    assert old.returncode == 0 and "Gitleaks 8.24.3" in old.stderr and "too old" in old.stderr
    assert "NOT CHECKED FOR SECRETS" in old.stderr and "8.25 or later" in old.stderr
    err = _run_hook(r, env, bindir, STUB_MODE="error", STUB_LOG=str(log))
    assert err.returncode == 0 and "stopped with exit 1" in err.stderr and "NOT CHECKED FOR SECRETS" in err.stderr


def test_a_gitleaks_the_hook_cannot_drive_says_so_loudly(repo, tmp_path):
    """3.4.0: a binary that does not run, or a version whose git command lacks --pre-commit and
    --staged, never passes silently: a loud warning with the version and path, and the commit goes
    through (the gate still checks)."""
    r, env = repo
    bindir, log = _stub(tmp_path, "x")
    broken = _run_hook(r, env, bindir, STUB_MODE="broken", STUB_LOG=str(log))
    assert broken.returncode == 0 and "does not run" in broken.stderr and "exec format error" in broken.stderr
    assert "NOT CHECKED FOR SECRETS" in broken.stderr and "brew install gitleaks" in broken.stderr
    nogit = _run_hook(r, env, bindir, STUB_MODE="nogit", STUB_LOG=str(log), STUB_VERSION="v8.31.0")
    assert nogit.returncode == 0 and "Gitleaks 8.31.0" in nogit.stderr and "cannot be driven" in nogit.stderr
    old7 = _run_hook(r, env, bindir, STUB_MODE="finding", STUB_LOG=str(log), STUB_VERSION="7.6.1")
    assert old7.returncode == 0 and "too old" in old7.stderr
    # Any supported version that finds a staged secret blocks, whatever its version string looks like.
    for v in ("v8.25.0", "8.29.1", "v8.30.1"):
        found = _run_hook(r, env, bindir, STUB_MODE="finding", STUB_LOG=str(log), STUB_VERSION=v)
        assert found.returncode == 1 and "COMMIT BLOCKED" in found.stderr, v


def test_missing_config_or_skip_variable_never_blocks(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "finding")
    (r / ".githooks" / "gitleaks.toml").unlink()
    p = _run_hook(r, env, bindir, STUB_MODE="finding", STUB_LOG=str(log))
    assert p.returncode == 0 and "install-hooks.sh" in p.stderr
    p = _run_hook(r, env, bindir, STUB_MODE="finding", STUB_LOG=str(log), HARNESS_SKIP_SECRET_HOOK="1")
    assert p.returncode == 0 and "skipped" in p.stderr


def test_a_gitleaksignore_file_is_called_out(repo, tmp_path):
    """Gitleaks 8 reads <repo>/.gitleaksignore even with --gitleaks-ignore-path elsewhere."""
    r, env = repo
    (r / ".gitleaksignore").write_text("x\n")
    bindir, log = _stub(tmp_path, "clean")
    p = _run_hook(r, env, bindir, STUB_MODE="clean", STUB_LOG=str(log))
    assert p.returncode == 0 and ".gitleaksignore" in p.stderr and "HX-SUPPRESS" in p.stderr


def _real_gitleaks(tmp_path: Path) -> Path | None:
    """A real Gitleaks: the one on PATH, else the image the gate pins, run through Docker with the
    test's folders mounted at the same paths (GitHub's ubuntu runners have Docker)."""
    if shutil.which("gitleaks"):
        return Path(shutil.which("gitleaks"))
    if not shutil.which("docker"):
        return None
    image = (ROOT / "harness" / "images" / "gitleaks" / "Dockerfile").read_text().split("FROM", 1)[1].split()[0]
    shim = tmp_path / "realbin" / "gitleaks"
    shim.parent.mkdir()
    shim.write_text("#!/bin/sh\n"
                    'd=$(pwd -P); t="${TMPDIR:-/tmp}"; tr=$(cd "$t" && pwd -P)\n'
                    f'exec docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$d:$d" -v "$t:$t" -v "$tr:$tr" -w "$d" {image} "$@"\n')
    shim.chmod(0o755)
    return shim


@pytest.mark.skipif(not (shutil.which("gitleaks") or shutil.which("docker")), reason="neither Gitleaks nor Docker")
def test_real_gitleaks_blocks_a_staged_secret_and_redacts_it(repo, tmp_path):
    r, env = repo
    env = {**env, "HARNESS_GITLEAKS": str(_real_gitleaks(tmp_path)), "TMPDIR": str(tmp_path)}
    value = "abcDEF" + "1234567890" + "xyzSECRET"  # built at run time: this file holds no secret
    (r / "appsettings.json").write_text('{\n "SecurityKey": "' + value + '"\n}\n')
    _git(r, "add", "appsettings.json", env=env)
    p = subprocess.run([SH, ".githooks/pre-commit"], cwd=r, capture_output=True, text=True, env=env)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "abp-jwt-security-key" in p.stdout + p.stderr and value not in p.stdout + p.stderr


def test_hook_files_are_lf_posix_sh_and_executable():
    for f in (HOOK, INSTALL):
        data = f.read_bytes()
        assert b"\r\n" not in data, f
        assert data.startswith(b"#!/bin/sh\n"), f
        assert subprocess.run([SH, "-n", str(f)]).returncode == 0, f
    # Committed executable (mode 100755), so a checkout on any platform can run it.
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-s", "--", str(HOOK), str(INSTALL)],
                         capture_output=True, text=True).stdout
    if out.strip():  # a git checkout (a copied tree has no index)
        assert all(ln.startswith("100755 ") for ln in out.splitlines()), out
    assert "eol=lf" in (TPL / ".gitattributes").read_text()


def test_hook_needs_no_bash_only_syntax():
    code = "\n".join(ln for ln in HOOK.read_text().splitlines() if not ln.lstrip().startswith("#"))
    for bashism in ("[[", "$(<", "local ", "function ", "<<<", "pipefail", "${PIPESTATUS"):
        assert bashism not in code, bashism


# --------------------------------------------------------------------------- install-hooks.sh


def test_install_copies_the_gate_config_and_turns_the_hook_on(repo, tmp_path):
    r, env = repo
    shutil.rmtree(r / ".githooks")
    p = subprocess.run([SH, str(INSTALL), "--target", str(r), "--msbuild"], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    hooks = r / ".githooks"
    assert (hooks / "pre-commit").read_bytes() == HOOK.read_bytes() and os.access(hooks / "pre-commit", os.X_OK)
    assert (hooks / "githooks.targets").read_bytes() == TARGETS.read_bytes()
    copied = (hooks / "gitleaks.toml").read_text()
    assert "install-hooks.sh" in copied.splitlines()[0] and "\n[extend]" not in copied
    defaults = (PR04_CONFIG.parent / "default" / "gitleaks.toml").read_text().replace("\n[allowlist]\n", "\n[[allowlists]]\n")
    assert defaults in copied and copied.index(defaults) < copied.index('id = "abp-jwt-security-key"')
    assert _git(r, "config", "--get", "core.hooksPath", env=env).stdout.strip() == ".githooks"
    assert "githooks/githooks.targets" in (r / "Directory.Build.targets").read_text()
    again = subprocess.run([SH, str(INSTALL), "--target", str(r), "--msbuild"], capture_output=True, text=True, env=env)
    assert again.returncode == 0 and "already" in again.stdout


def test_install_leaves_another_hooks_path_and_an_existing_build_file_alone(repo):
    r, env = repo
    _git(r, "config", "core.hooksPath", ".husky", env=env)
    (r / "Directory.Build.targets").write_text("<Project />\n")
    p = subprocess.run([SH, str(INSTALL), "--target", str(r), "--msbuild"], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    assert _git(r, "config", "--get", "core.hooksPath", env=env).stdout.strip() == ".husky"
    assert (r / "Directory.Build.targets").read_text() == "<Project />\n" and "<Import Project=" in p.stdout


# --------------------------------------------------------------------------- githooks.targets


def test_targets_guard_conditions():
    target = ET.parse(TARGETS).getroot().find("Target")
    cond = target.get("Condition")
    for must in ("'$(CI)' == ''", "'$(GITHUB_ACTIONS)' == ''", "'$(TF_BUILD)' == ''", "'$(DesignTimeBuild)' != 'true'",
                 "'$(ContinuousIntegrationBuild)' != 'true'", "'$(HarnessGitHooks)' != 'false'",
                 "Exists('$(MSBuildThisFileDirectory)pre-commit')"):
        assert must in cond, must
    execs = target.findall("Exec")
    assert execs and all(e.get("ContinueOnError") == "true" and e.get("IgnoreExitCode") == "true" for e in execs)
    sets = [e for e in execs if e.get("Command") == "git config core.hooksPath .githooks"]
    assert len(sets) == 1 and "_HarnessEnableHooks" in sets[0].get("Condition")


DOTNET = shutil.which("dotnet")


def _msbuild_repo(tmp_path: Path, name: str, gcfg: Path) -> tuple[Path, dict]:
    env = _clean_env(GIT_CONFIG_GLOBAL=str(gcfg), DOTNET_NOLOGO="1", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                     DOTNET_SKIP_FIRST_TIME_EXPERIENCE="1", MSBUILDDISABLENODEREUSE="1")
    r = tmp_path / name
    (r / ".githooks").mkdir(parents=True)
    (r / "src").mkdir()
    shutil.copy(HOOK, r / ".githooks" / "pre-commit")
    shutil.copy(TARGETS, r / ".githooks" / "githooks.targets")
    (r / "Directory.Build.targets").write_text(
        '<Project>\n  <Import Project="$(MSBuildThisFileDirectory).githooks/githooks.targets" />\n</Project>\n')
    # No SDK, no restore: a plain project with a Build target, so the test is fast and offline.
    (r / "src" / "p.proj").write_text('<Project>\n  <Import Project="../Directory.Build.targets" />\n  <Target Name="Build" />\n</Project>\n')
    _git(r, "init", "-q", env=env)
    return r, env


def _build(r: Path, env: dict, *props):
    return subprocess.run([DOTNET, "msbuild", "p.proj", "-nologo", "-v:m", "-t:Build", "-nodeReuse:false", *props],
                          cwd=r / "src", capture_output=True, text=True, env=env, timeout=300)


@pytest.mark.skipif(not DOTNET, reason="dotnet not installed (GitHub's ubuntu runners have it)")
def test_targets_turn_the_hook_on_once_and_only_on_a_developer_build(tmp_path):
    gcfg = tmp_path / "gitconfig"
    gcfg.write_text("")
    r, env = _msbuild_repo(tmp_path, "dev", gcfg)
    b = _build(r, env)
    assert b.returncode == 0, b.stdout + b.stderr
    assert "turned on the local secret hook" in b.stdout
    assert _git(r, "config", "--get", "core.hooksPath", env=env).stdout.strip() == ".githooks"
    again = _build(r, env)
    assert again.returncode == 0 and "turned on" not in again.stdout and "warning" not in again.stdout.lower()

    ci, ci_env = _msbuild_repo(tmp_path, "ci", gcfg)
    b = _build(ci, {**ci_env, "CI": "true"})
    assert b.returncode == 0 and _git(ci, "config", "--get", "core.hooksPath", env=ci_env).returncode == 1


@pytest.mark.skipif(not DOTNET, reason="dotnet not installed (GitHub's ubuntu runners have it)")
def test_targets_leave_other_hook_setups_alone_and_never_break_the_build(tmp_path):
    gcfg = tmp_path / "gitconfig"
    gcfg.write_text("")
    other, env = _msbuild_repo(tmp_path, "other", gcfg)
    _git(other, "config", "core.hooksPath", ".husky", env=env)
    assert _build(other, env).returncode == 0
    assert _git(other, "config", "--get", "core.hooksPath", env=env).stdout.strip() == ".husky"

    own, env = _msbuild_repo(tmp_path, "own", gcfg)
    (own / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n")
    assert _build(own, env).returncode == 0
    assert _git(own, "config", "--get", "core.hooksPath", env=env).returncode == 1

    off, env = _msbuild_repo(tmp_path, "off", gcfg)
    assert _build(off, env, "-p:HarnessGitHooks=false").returncode == 0
    assert _git(off, "config", "--get", "core.hooksPath", env=env).returncode == 1

    nogit, env = _msbuild_repo(tmp_path, "nogit", gcfg)
    shutil.rmtree(nogit / ".git")
    b = _build(nogit, env)
    assert b.returncode == 0 and "warning" not in b.stdout.lower(), b.stdout


# --------------------------------------------------------------------------- 4.0.0-beta.5 FR10-1/FR10-2


def test_stub_staged_binary_looking_file_gets_a_dir_scan_of_a_nul_free_copy(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "clean")
    (r / "src").mkdir()
    (r / "src/S.cs").write_bytes("class S { }\n".encode("utf-16"))
    (r / "README.md").write_text("plain\n")
    _git(r, "add", "-A", env=env)
    p = _run_hook(r, env, bindir, STUB_MODE="clean", STUB_LOG=str(log))
    assert p.returncode == 0, p.stderr
    calls = log.read_text().splitlines()
    assert any(c.startswith("dir ") and "--exit-code 42" in c for c in calls), calls
    assert "1 staged file(s) git shows as binary" in p.stderr


def test_stub_quoted_name_is_copied_by_its_real_name(repo, tmp_path):
    # review of #307 M3: --numstat without -z quotes such a name, so cat-file found no file.
    r, env = repo
    bindir, log = _stub(tmp_path, "clean")
    (r / "src").mkdir()
    (r / 'src/a "b"\tc.cs').write_bytes("class S { }\n".encode("utf-16"))
    _git(r, "add", "-A", env=env)
    p = _run_hook(r, env, bindir, STUB_MODE="clean", STUB_LOG=str(log))
    assert p.returncode == 0, p.stderr
    assert "1 staged file(s) git shows as binary" in p.stderr


def test_stub_no_binary_looking_file_no_second_scan(repo, tmp_path):
    r, env = repo
    bindir, log = _stub(tmp_path, "clean")
    (r / "README.md").write_text("plain\n")
    _git(r, "add", "-A", env=env)
    assert _run_hook(r, env, bindir, STUB_MODE="clean", STUB_LOG=str(log)).returncode == 0
    assert not any(c.startswith("dir ") for c in log.read_text().splitlines())


@pytest.mark.skipif(not (shutil.which("gitleaks") or shutil.which("docker")), reason="neither Gitleaks nor Docker")
@pytest.mark.parametrize("how", ["utf16", "nested-minus-diff", "quoted-name"])
def test_real_gitleaks_blocks_a_staged_secret_git_shows_as_binary(repo, tmp_path, how):
    r, env = repo
    env = {**env, "HARNESS_GITLEAKS": str(_real_gitleaks(tmp_path)), "TMPDIR": str(tmp_path)}
    value = "ghp_" + "Zq8Lr2Xv9TnB4wKp7YhD3sFj6Gm1Hc5Ae0Uy"   # built at run time
    text = 'class S { const string T = "' + value + '"; }\n'
    (r / "src").mkdir()
    if how == "utf16":
        (r / "src/S.cs").write_bytes(text.encode("utf-16"))
    elif how == "quoted-name":
        # review of #307 M3: git quotes a name with a quote, tab or backslash unless -z is used.
        (r / 'src/a "b"\tc\\d.cs').write_bytes(text.encode("utf-16"))
    else:
        (r / "src/.gitattributes").write_text("*.cs -diff\n")
        (r / "src/S.cs").write_text(text)
    _git(r, "add", "-A", env=env)
    p = subprocess.run([SH, ".githooks/pre-commit"], cwd=r, capture_output=True, text=True, env=env)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "github-pat" in p.stdout + p.stderr and value not in p.stdout + p.stderr
    assert "in a file git shows as binary" in p.stdout + p.stderr
