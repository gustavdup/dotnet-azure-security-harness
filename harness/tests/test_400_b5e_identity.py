"""4.0.0-beta.5 (B5E): the agent identity floor in `setup.sh self-improve doctor` (selfimprove_setup.py identity).

The self-improvement App and the Copilot cloud agent are never a code owner, never a ruleset bypass actor, and the
App has neither the Workflows nor the Administration permission. Read only; unreadable is ERROR, never a pass.
No network: gh and the installation read are fakes.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "harness" / "azure" / "lib"))
sys.path.insert(0, str(ROOT / "harness" / "lib"))
import selfimprove_setup as SIS  # noqa: E402

REPO = "o/r"
CLEAN_APP = {"slug": "si-app", "id": 77, "permissions": {"contents": "write", "pull_requests": "write",
                                                          "metadata": "read"}}
CO = "/src/ @lead\n/.github/workflows/ @lead @sec\n"


def levels(found):
    return [lvl for lvl, _ in found]


def floor(app=CLEAN_APP, co=CO, owners=("lead", "sec"), rulesets=(), agents=("si-app[bot]",)):
    return SIS.identity_floor(app, co, list(owners) if owners is not None else None,
                              list(rulesets) if rulesets is not None else None, list(agents))


def test_clean_app_passes():
    found = floor()
    assert set(levels(found)) == {SIS.ID_OK}, found


@pytest.mark.parametrize("perm,value", [("workflows", "write"), ("administration", "read")])
def test_forbidden_permission_fails(perm, value):
    app = {**CLEAN_APP, "permissions": {**CLEAN_APP["permissions"], perm: value}}
    found = floor(app=app)
    assert SIS.ID_FAIL in levels(found)
    assert any(perm.capitalize() in line for lvl, line in found if lvl == SIS.ID_FAIL)


def test_unreadable_app_is_error_never_pass():
    found = floor(app={"error": "HARNESS_SI_APP_KEY_FILE is not set"})
    assert levels(found) == [SIS.ID_ERROR]
    assert SIS.KEY_FILE_ENV in found[0][1]


def test_permissions_missing_is_error():
    assert SIS.ID_ERROR in levels(floor(app={"slug": "si-app", "id": 77}))


def test_unreadable_rulesets_is_error():
    assert SIS.ID_ERROR in levels(floor(rulesets=None))


def test_app_as_code_owner_fails_in_codeowners_or_recorded():
    assert SIS.ID_FAIL in levels(floor(co=CO + "/docs/ @si-app[bot]\n"))
    assert SIS.ID_FAIL in levels(floor(owners=("lead", "si-app[bot]")))


def test_app_as_bypass_actor_fails_and_a_user_bypass_does_not():
    rs = [{"name": "baseline-code-owner-review",
           "bypass_actors": [{"actor_id": 77, "actor_type": "Integration", "bypass_mode": "always"}]}]
    assert SIS.ID_FAIL in levels(floor(rulesets=rs))
    rs = [{"name": "baseline-code-owner-review",
           "bypass_actors": [{"actor_id": 77, "actor_type": "User", "bypass_mode": "pull_request"}]}]
    assert SIS.ID_FAIL not in levels(floor(rulesets=rs))


def test_agent_logins_without_the_bot_warns():
    found = floor(agents=())
    assert levels(found).count(SIS.ID_WARN) == 1
    assert SIS.ID_FAIL not in levels(found)


@pytest.mark.parametrize("who", ["copilot-swe-agent", "Copilot"])
def test_copilot_as_code_owner_fails_even_without_an_app(who):
    found = SIS.identity_floor(None, CO + f"/x/ @{who}\n", ["lead"], [], [])
    assert SIS.ID_FAIL in levels(found)


def test_no_app_configured_is_ok():
    assert levels(SIS.identity_floor(None, CO, ["lead"], [], [])) == [SIS.ID_OK]


def test_identity_problems_counts_fail_and_error_only():
    probs = SIS.identity_problems([(SIS.ID_OK, "a"), (SIS.ID_WARN, "b"), (SIS.ID_FAIL, "c"), (SIS.ID_ERROR, "d")])
    assert [SIS.counts(p) for p in probs] == [False, True, True]


def test_recorded_owners_and_codeowners_logins():
    assert SIS.recorded_owners('[code_owners]\nowners = ["@Lead", "sec"]\n') == ["lead", "sec"]
    assert SIS.recorded_owners("[codeowners]\nowners = []\n") is None
    assert SIS.recorded_owners(None) is None
    assert SIS.codeowners_logins("# c\n/a/ @A @org/t # tail @x\n/b/ me@example.com\n") == {"a", "org/t"}


# ------------------------------------------------------------------------------- Q17


def test_copilot_engine_refused_with_one_owner():
    assert SIS.copilot_engine_refusal(["lead"]) == "the Copilot engine needs a second owner to approve its pull requests"
    assert "second owner" in SIS.copilot_engine_refusal(None)
    assert SIS.copilot_engine_refusal(["lead", "sec"]) == ""


# ------------------------------------------------------------------------------- reading GitHub (fakes)


class FakeGh:
    def __init__(self, files=None, variables=None, owner_type="User", rulesets=None, fail=()):
        self.files = files or {}
        self.variables = variables or {}
        self.owner_type = owner_type
        self.rulesets = rulesets if rulesets is not None else []
        self.fail = set(fail)
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        assert args[0] in ("api", "variable"), args
        if args[0] == "variable":
            assert args[1] == "get"
            v = self.variables.get(args[2])
            return (0, v + "\n") if v and "--env" not in args else (1, "not found")
        path = args[1]
        assert not any(a in ("-X", "--method", "-f", "-F") for a in args), args   # read only
        for f in self.fail:
            if path.startswith(f):
                return 1, "HTTP 403"
        if "/contents/" in path:
            name = path.split("/contents/", 1)[1]
            return (0, self.files[name]) if name in self.files else (1, "HTTP 404")
        if path == f"repos/{REPO}":
            return 0, self.owner_type + "\n"
        if path.startswith(f"repos/{REPO}/rulesets?"):
            return 0, json.dumps([{"id": i} for i, _ in enumerate(self.rulesets)])
        if path.startswith(f"repos/{REPO}/rulesets/"):
            return 0, json.dumps(self.rulesets[int(path.rsplit("/", 1)[1])])
        if path.startswith("orgs/o/installations"):
            return 0, json.dumps({"installations": [{"app_id": 77, "app_slug": "si-app", "client_id": "Iv1.abc",
                                                     "permissions": {"contents": "write", "workflows": "write"}}]})
        return 1, "HTTP 404"


def baseline(owners):
    return "[code_owners]\nowners = [" + ", ".join(f'"{o}"' for o in owners) + "]\n"


def run_identity(gh, env=None, fetch=None, capsys=None):
    code = SIS.cmd_identity(SimpleNamespace(repo=REPO), gh=gh, env=env or {}, fetch=fetch)
    return code, (capsys.readouterr().out if capsys else "")


def test_identity_without_an_app_passes(capsys):
    gh = FakeGh(files={".github/CODEOWNERS": CO, ".harness/baseline.toml": baseline(["lead", "sec"])})
    code, out = run_identity(gh, capsys=capsys)
    assert code == 0, out


def test_identity_user_account_without_key_is_error(capsys):
    gh = FakeGh(files={".github/CODEOWNERS": CO}, variables={"HARNESS_SI_APP_ID": "Iv1.abc"})
    code, out = run_identity(gh, capsys=capsys)
    assert code == 2 and "ERROR" in out and SIS.KEY_FILE_ENV in out


def test_identity_reads_the_installation_with_the_key_file(capsys, monkeypatch):
    gh = FakeGh(files={".github/CODEOWNERS": CO}, variables={"HARNESS_SI_APP_ID": "Iv1.abc",
                                                             "HARNESS_AGENT_LOGINS": "si-app[bot]"})
    monkeypatch.setattr(SIS, "app_jwt", lambda ref, key: "jwt")
    seen = {}

    def fetch(repo, jwt):
        seen["args"] = (repo, jwt)
        return {"app_slug": "si-app", "app_id": 77, "permissions": {"contents": "write", "administration": "read"}}
    code, out = run_identity(gh, env={SIS.KEY_FILE_ENV: "/k.pem"}, fetch=fetch, capsys=capsys)
    assert seen["args"] == (REPO, "jwt")
    assert code == 1 and "Administration" in out


def test_identity_organization_reads_installations(capsys):
    gh = FakeGh(files={".github/CODEOWNERS": CO}, variables={"HARNESS_SI_APP_ID": "Iv1.abc"},
                owner_type="Organization")
    code, out = run_identity(gh, capsys=capsys)
    assert code == 1 and "Workflows" in out


def test_identity_unreadable_rulesets_is_error(capsys):
    gh = FakeGh(files={".github/CODEOWNERS": CO}, variables={"HARNESS_SI_APP_ID": "Iv1.abc"},
                owner_type="Organization", fail=(f"repos/{REPO}/rulesets",))
    code, _out = run_identity(gh, capsys=capsys)
    assert code == 2


def test_identity_refuses_cloud_agent_with_one_owner(capsys):
    from harnesslib.selfimprove import names
    files = {".github/CODEOWNERS": CO, ".harness/baseline.toml": baseline(["lead"]),
             f".harness/{names.SETTINGS_FILE}": "provider: copilot\ncode_engine: cloud-agent\n"}
    code, out = run_identity(FakeGh(files=files), capsys=capsys)
    assert code == 1 and "the Copilot engine needs a second owner to approve its pull requests" in out
    files[".harness/baseline.toml"] = baseline(["lead", "sec"])
    code, out = run_identity(FakeGh(files=files), capsys=capsys)
    assert code == 0, out


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")
def test_app_jwt_is_rs256_and_verifies(tmp_path):
    key, pub = tmp_path / "k.pem", tmp_path / "p.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    jwt = SIS.app_jwt("Iv1.abc", str(key), now=1_000_000)
    head, body, sig = jwt.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    import base64
    assert json.loads(base64.urlsafe_b64decode(pad(head))) == {"alg": "RS256", "typ": "JWT"}
    claims = json.loads(base64.urlsafe_b64decode(pad(body)))
    assert claims == {"iat": 1_000_000 - 60, "exp": 1_000_000 + 540, "iss": "Iv1.abc"}
    (tmp_path / "sig").write_bytes(base64.urlsafe_b64decode(pad(sig)))
    (tmp_path / "msg").write_bytes(f"{head}.{body}".encode())
    v = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(tmp_path / "sig"),
                        str(tmp_path / "msg")], capture_output=True, text=True)
    assert v.returncode == 0, v.stderr


def test_app_jwt_bad_key_raises(tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a key")
    with pytest.raises(RuntimeError):
        SIS.app_jwt("1", str(bad))


# ------------------------------------------------------------------------------- Q17 at `self-improve on` (gate)


def _gate(tmp_path, monkeypatch, engine, baseline_text):
    monkeypatch.setattr(SIS, "gate", lambda p: (0, "ok"))
    s = tmp_path / "self-improve.yml"
    s.write_text(f"enabled: true\nprovider: copilot\ncode_engine: {engine}\n")
    b = None
    if baseline_text is not None:
        b = tmp_path / "baseline.toml"
        b.write_text(baseline_text)
    return SIS.cmd_gate(SimpleNamespace(settings=str(s), baseline="" if b is None else str(b)))


def test_gate_refuses_cloud_agent_with_one_owner(tmp_path, monkeypatch, capsys):
    assert _gate(tmp_path, monkeypatch, "cloud-agent", baseline(["lead"])) == 1
    assert "the Copilot engine needs a second owner to approve its pull requests" in capsys.readouterr().out
    assert _gate(tmp_path, monkeypatch, "cloud-agent", None) == 1
    assert _gate(tmp_path, monkeypatch, "cloud-agent", baseline(["lead", "sec"])) == 0
    assert _gate(tmp_path, monkeypatch, "runner", baseline(["lead"])) == 0


def test_gate_without_baseline_argument_is_unchanged(tmp_path, monkeypatch):
    monkeypatch.setattr(SIS, "gate", lambda p: (0, "ok"))
    s = tmp_path / "self-improve.yml"
    s.write_text("provider: copilot\ncode_engine: cloud-agent\n")
    assert SIS.cmd_gate(SimpleNamespace(settings=str(s))) == 0


# ------------------------------------------------------------------------------- review 334 regressions


def test_mf2_per_role_engine_is_refused_with_one_owner(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(SIS, "gate", lambda p: (0, "ok"))
    s = tmp_path / "self-improve.yml"
    s.write_text("provider: copilot\ncode_engine: runner\nroles:\n  code:\n    engine: cloud-agent\n")
    b = tmp_path / "baseline.toml"
    b.write_text(baseline(["lead"]))
    assert SIS.cmd_gate(SimpleNamespace(settings=str(s), baseline=str(b))) == 1
    assert "second owner" in capsys.readouterr().out


@pytest.mark.parametrize("owners", [["someone", "SomeOne"], ["lead", "@lead"], ["lead", "CHANGE-ME-owner"]])
def test_mf2_duplicate_or_placeholder_owners_count_once(owners, tmp_path, monkeypatch):
    assert _gate(tmp_path, monkeypatch, "cloud-agent", baseline(owners)) == 1


def test_mf2_identity_reads_the_per_role_engine(capsys):
    from harnesslib.selfimprove import names
    files = {".github/CODEOWNERS": CO, ".harness/baseline.toml": baseline(["lead"]),
             f".harness/{names.SETTINGS_FILE}": "provider: copilot\ncode_engine: runner\nroles:\n  code:\n    engine: cloud-agent\n"}
    code, out = run_identity(FakeGh(files=files), capsys=capsys)
    assert code == 1 and "second owner" in out


def test_s1_unreadable_codeowners_or_variable_is_error(capsys):
    gh = FakeGh(files={".harness/baseline.toml": baseline(["lead", "sec"])}, fail=(f"repos/{REPO}/contents/.github",))
    code, out = run_identity(gh, capsys=capsys)
    assert code == 2 and "could not read" in out

    class VarFails(FakeGh):
        def __call__(self, args):
            if args[0] == "variable":
                return 1, "HTTP 401: Bad credentials"
            return super().__call__(args)
    code, out = run_identity(VarFails(files={".github/CODEOWNERS": CO}), capsys=capsys)
    assert code == 2 and "variable" in out
