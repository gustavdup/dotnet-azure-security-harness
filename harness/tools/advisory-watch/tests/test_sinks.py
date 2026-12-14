import io
import json

import pytest

from advisory_watch.manifest import ConfigError
from advisory_watch.sinks import build_sinks
from advisory_watch.sinks.base import SinkError
from advisory_watch.sinks.stdout import StdoutSink
from advisory_watch.sinks.teams import TeamsSink, build_card

from .test_payload import good

FAKE_HOOK = "https://example.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=TEST"


def test_teams_posts_card_through_injected_poster(monkeypatch):
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", FAKE_HOOK)
    sent = []
    sink = TeamsSink({"routes": ["page", "teams"]}, poster=lambda url, body: sent.append((url, body)) or 202)
    sink.emit(good(), "page")
    url, body = sent[0]
    card = body["attachments"][0]
    assert body["type"] == "message" and card["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert card["content"]["body"][0]["text"].startswith("[PAGE]")


def test_teams_without_env_fails_closed():
    sink = TeamsSink({}, poster=lambda u, b: 200)
    with pytest.raises(SinkError, match="not set"):
        sink.emit(good(), "teams")


def test_teams_refuses_non_workflows_host(monkeypatch):
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", "https://attacker.example.com/hook")
    with pytest.raises(SinkError, match="allowed"):
        TeamsSink({}, poster=lambda u, b: 200).emit(good(), "teams")


def test_teams_http_error_and_cap(monkeypatch):
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", FAKE_HOOK)
    with pytest.raises(SinkError, match="HTTP 500"):
        TeamsSink({}, poster=lambda u, b: 500).emit(good(), "teams")
    sink = TeamsSink({"max_posts_per_run": 1}, poster=lambda u, b: 200)
    sink.emit(good(), "teams")
    with pytest.raises(SinkError, match="deferred"):
        sink.emit(good(), "teams")


def test_teams_without_poster_never_reaches_network_in_tests(monkeypatch):
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", FAKE_HOOK)
    with pytest.raises(SinkError):  # socket is blocked by conftest
        TeamsSink({}).emit(good(), "teams")


def test_stdout_text_and_json():
    buf = io.StringIO()
    StdoutSink({"stream": buf}).emit(good(), "page")
    assert buf.getvalue().startswith("[PAGE] FAIL critical/high cisa_kev fortigate-vpn CVE-1")
    buf = io.StringIO()
    StdoutSink({"stream": buf, "format": "json"}).emit(good(), "page")
    assert json.loads(buf.getvalue())["dedup_key"]


def test_build_sinks_rejects_stubs_and_unknown():
    with pytest.raises(ConfigError, match="stub"):
        build_sinks([{"type": "azure_monitor"}])
    with pytest.raises(ConfigError, match="stub"):
        build_sinks([{"type": "uptimerobot_heartbeat"}])
    with pytest.raises(ConfigError, match="unknown sink"):
        build_sinks([{"type": "slack"}])
    with pytest.raises(ConfigError, match="routes"):
        build_sinks([{"type": "stdout", "routes": ["everything"]}])


def test_card_has_links():
    card = build_card(good(run_url="https://github.com/o/r/actions/runs/1"))
    titles = [a["title"] for a in card["attachments"][0]["content"]["actions"]]
    assert titles == ["Advisory", "Workflow run"]
