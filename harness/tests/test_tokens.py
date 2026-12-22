"""Reader tokens: one token serves every reader, whitespace is cleaned, refusals are plain."""
from harnesslib import tokens as T
from harnesslib import guards
from harnesslib.scanners import Outcome


def test_order_per_check():
    env = {"ESTATE_READER_TOKEN": "", "BASELINE_TOKEN": "base\n", "GH_API_TOKEN": "job"}
    assert T.pick(env, "EST-07") == ("BASELINE_TOKEN", "base")      # one token serves both
    assert T.pick(env, "GH-BASELINE") == ("BASELINE_TOKEN", "base")
    env["ESTATE_READER_TOKEN"] = "  reader  "
    assert T.pick(env, "EST-07") == ("ESTATE_READER_TOKEN", "reader")
    assert T.pick(env, "GH-BASELINE") == ("BASELINE_TOKEN", "base")
    assert T.pick({"GH_API_TOKEN": "job", "BASELINE_TOKEN": " \n"}, "EST-07") == (T.JOB_TOKEN, "job")


def test_header_safety():
    assert T.header_safe("github_pat_ABC123_x")
    assert not T.header_safe("abc\ndef") and not T.header_safe("") and not T.header_safe("a b")


def test_messages_are_plain_and_name_the_secret():
    m = T.rejected_message("BASELINE_TOKEN")
    assert m.startswith("BASELINE_TOKEN is set but GitHub rejects it: copy it again and re-run `gh secret set BASELINE_TOKEN`")
    assert "Error" not in m
    assert "gh secret set ESTATE_READER_TOKEN" in T.unusable_message("ESTATE_READER_TOKEN")


def test_gh_get_refusal_is_plain(monkeypatch):
    import urllib.error
    from harnesslib import __main__ as M

    def boom(req, timeout=30):
        raise urllib.error.HTTPError(req.full_url, 401, "Bad credentials", {}, None)
    monkeypatch.setattr(M.urllib.request, "urlopen", boom)
    try:
        M.gh_get("/x", ("BASELINE_TOKEN", "tok"))
    except T.TokenRejected as exc:
        assert "BASELINE_TOKEN is set but GitHub rejects it" in str(exc) and "tok" not in str(exc).split(":")[0]
    else:
        raise AssertionError("expected TokenRejected")
    # the job token keeps the old behaviour: the check reads the HTTP status
    assert M.gh_get("/x", (T.JOB_TOKEN, "job")) == (401, None)
    # a token with a line break inside never reaches http.client
    try:
        M.gh_get("/x", ("ESTATE_READER_TOKEN", "ab\ncd"))
    except T.TokenRejected as exc:
        assert "ab" not in str(exc) and "ValueError" not in str(exc)
    else:
        raise AssertionError("expected TokenRejected")


def test_with_start_turns_a_refusal_into_plain_error(monkeypatch, tmp_path):
    from harnesslib import __main__ as M
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")

    def run():
        raise T.TokenRejected(T.rejected_message("BASELINE_TOKEN"))
    M._with_start("EST-07", run)
    text = (tmp_path / "results" / "EST-07.result").read_text()
    assert "ERROR" in text and "token_rejected" in text and "copy it again" in text and "TokenRejected" not in text


def test_wf01_includes_dependabot_sync():
    ok = Outcome("PASS", "ok", 5, 5)
    assert guards.with_dependabot_sync(ok, []) is ok
    o = guards.with_dependabot_sync(ok, ["entry npm: schedule.interval is daily"])
    assert o.status == "FAIL" and o.reason == "dependabot_config_drift" and o.new_findings == 1
    assert o.findings[0]["file"] == ".github/dependabot.yml"
    bad = Outcome("FAIL", "workflow_hardening", 0, 5, new_findings=2, detail="x")
    o = guards.with_dependabot_sync(bad, ["p"])
    assert o.status == "FAIL" and o.new_findings == 3 and o.reason == "workflow_hardening+dependabot_config_drift"


def test_estate_tokens_are_environment_secrets_in_the_rejection_message():
    """3.4.0 round 2 S5: a rejected estate token is set again on its environment, never as a repo secret,
    with its own permissions (not the nightly reader's list)."""
    g = T.rejected_message("ESTATE_GITHUB_TOKEN")
    assert "gh secret set ESTATE_GITHUB_TOKEN --env harness-main" in g and "never a repo secret" in g
    assert "Members and Administration read" in g and "Code scanning alerts" not in g
    d = T.rejected_message("ESTATE_DEPLOYMENTS_TOKEN")
    assert "gh secret set ESTATE_DEPLOYMENTS_TOKEN --env harness-estate" in d and "Deployments read" in d
    assert "--env harness-main" in T.unusable_message("ESTATE_GITHUB_TOKEN")
    assert "--env" not in T.rejected_message("BASELINE_TOKEN")
