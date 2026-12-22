"""FX-R4 group B: fixes from release review round 4 (4.0.0 beta.3) in the self-improvement runner,
providers, go-ahead and guard. Each test names the review row it covers."""
from __future__ import annotations

import json
import subprocess
from datetime import date

import pytest

from harnesslib.selfimprove import names, providers
from harnesslib.selfimprove.model import RoleSpec
from harnesslib.selfimprove.providers import ProviderError, RoleCall

# ---------------------------------------------------------------- LIVE4-4: Claude CLI exit 1 with the reason in stdout

# What the installed Claude Code CLI wrote with a made-up token (review probe err_probe.py): exit 1,
# nothing on stderr, the reason in the JSON result on stdout.
API_401 = json.dumps({
    "type": "result", "subtype": "success", "is_error": True, "api_error_status": 401, "duration_ms": 312,
    "num_turns": 1, "result": "Failed to authenticate. API Error: 401 OAuth access token is invalid.",
    "session_id": "00000000-0000-0000-0000-000000000000", "total_cost_usd": 0,
    "usage": {"input_tokens": 0, "output_tokens": 0}, "permission_denials": [],
})
MODEL_404 = json.dumps({
    "type": "result", "subtype": "success", "is_error": True, "api_error_status": 404,
    "result": "There's an issue with the selected model (claude-nope). It may not exist or you may not have access to it.",
    "total_cost_usd": 0, "usage": {}})


def _runner(stdout, returncode=1, stderr=""):
    def run(argv, **kw):
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    return run


def _provider(name, stdout, returncode=1):
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "t", "HARNESS_SI_ANTHROPIC_API_KEY": "k"}
    return providers.get(name, runner=_runner(stdout, returncode), which=lambda b: "/usr/bin/" + b, env=env)


def _call():
    return RoleCall(role="plan", instructions="Harness instructions.", data={"word": "x"}, tools="none")


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
@pytest.mark.parametrize("stdout,want", [
    (API_401, "Failed to authenticate. API Error: 401"),
    ("progress line\n" + API_401 + "\n", "Failed to authenticate"),
    (MODEL_404, "issue with the selected model (claude-nope)"),
    (json.dumps({"type": "result", "subtype": "error_max_turns", "is_error": True}), "error_max_turns"),
])
def test_live4_4_exit_1_reports_the_reason_from_the_json_result(name, stdout, want):
    with pytest.raises(ProviderError) as e:
        _provider(name, stdout).run(RoleSpec("plan", name), _call())
    msg = str(e.value)
    assert msg.startswith("claude: exit 1: the call ended with ") and want in msg
    assert '{"' not in msg                    # never the middle of the JSON again


def test_live4_4_the_api_status_is_named_when_the_message_lacks_it():
    out = json.dumps({"type": "result", "subtype": "success", "is_error": True, "api_error_status": 429,
                      "result": "Rate limited, try later.", "usage": {}})
    with pytest.raises(ProviderError, match=r"Rate limited, try later\. \(API status 429\)"):
        _provider("claude", out).run(RoleSpec("plan", "claude"), _call())


@pytest.mark.parametrize("stdout", ["", "not json at all", json.dumps({"type": "system", "subtype": "init"}),
                                    json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "ok"})])
def test_live4_4_without_an_error_result_the_old_tail_is_kept(stdout):
    with pytest.raises(ProviderError, match=r"^claude: exit 1: ") as e:
        _provider("claude", stdout).run(RoleSpec("plan", "claude"), _call())
    assert "the call ended with" not in str(e.value)


def test_live4_4_a_secret_in_the_reason_is_not_shown():
    out = json.dumps({"type": "result", "subtype": "success", "is_error": True,
                      "result": "bad key sk-ant-api03-" + "A" * 90, "usage": {}})
    with pytest.raises(ProviderError) as e:
        _provider("claude", out).run(RoleSpec("plan", "claude"), _call())
    assert "an error (is_error)" in str(e.value) and "sk-ant" not in str(e.value)


@pytest.mark.parametrize("name", ["claude", "claude-subscription"])
def test_live4_4_doctor_live_names_the_reason(name):
    p = _provider(name, API_401)
    env = {names.SECRET_CLAUDE_OAUTH_TOKEN: "t", names.VAR_CLAUDE_OAUTH_TOKEN_CREATED: date.today().isoformat(),
           "HARNESS_SI_ANTHROPIC_API_KEY": "k"}
    probs = p.doctor(RoleSpec("plan", name, model="claude-opus-5-5", effort="medium"), env, live=True)
    assert any("401" in x and "Failed to authenticate" in x and "claude-opus-5-5" in x for x in probs), probs


# ---------------------------------------------------------------- LIVE4-5: the harness's own edits keep a go-ahead


class _GoAheadGH:
    """The review probe's stub: a person (admin) applied harness-go-ahead at 10:00; GraphQL answers one
    later edit of the issue body in GitHub's own shape (a Bot's login has no [bot] suffix)."""

    def __init__(self, editor):
        self.editor = editor

    def paginate(self, path, params=None, key=None, max_pages=10):
        return iter([{"event": "labeled", "label": {"name": names.LABEL_GO_AHEAD},
                      "actor": {"login": "owner1", "type": "User"}, "created_at": "2026-12-23T10:00:00Z"}])

    def request(self, method, path, body=None, params=None, headers=None):
        return {"permission": "admin", "role_name": "admin"}

    def graphql(self, q, v=None, headers=None):
        assert "__typename" in q
        return {"repository": {"issue": {"userContentEdits": {"nodes": [
            {"editedAt": "2026-12-23T10:05:00Z", "editor": self.editor}]}}}}


@pytest.mark.parametrize("editor,valid", [
    ({"__typename": "Bot", "login": "github-actions"}, True),          # the workflow token (publish, a scan)
    ({"__typename": "Bot", "login": "harness-si-test"}, True),         # the harness App (HARNESS_SI_WRITER_LOGINS)
    ({"__typename": "Bot", "login": "Harness-SI-Test"}, True),
    ({"login": "github-actions[bot]"}, True),                          # REST form still counts
    ({"__typename": "User", "login": "github-actions"}, False),        # a person named like the bot
    ({"__typename": "User", "login": "harness-si-test"}, False),
    ({"__typename": "Bot", "login": "dependabot"}, False),             # another bot
    ({"__typename": "User", "login": "mallory"}, False),
    ({"login": "github-actions"}, False),                              # no type: fail closed
    (None, False),                                                     # deleted account: fail closed
])
def test_live4_5_graphql_editor_logins_compare_with_rest_writer_logins(monkeypatch, editor, valid):
    from harnesslib.selfimprove import config, goahead
    monkeypatch.setenv(names.VAR_WRITER_LOGINS, "harness-si-test[bot]")
    monkeypatch.setenv(names.VAR_AGENT_LOGINS, "")
    r = goahead.check(_GoAheadGH(editor), "o/r", 7, config.load(None))
    assert r.valid is valid, r.reason
    if not valid:
        assert "edited by someone other than the harness" in r.reason
