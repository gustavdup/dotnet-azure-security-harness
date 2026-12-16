"""Microsoft Teams sink, through a Teams Workflows (Power Automate) webhook.

The webhook URL is read from an environment variable (default
TEAMS_WEBHOOK_URL), filled from a GitHub Actions secret. It is never stored in
a file. The body is the shape the Workflows "When a Teams webhook request is
received" trigger expects: a message with one Adaptive Card attachment.
# VERIFY the card renders in the team's channel and that the webhook host is on
# ALLOWED_HOST_SUFFIXES (Workflows URLs have been seen on *.logic.azure.com and
# *.powerplatform.com).

At most max_posts_per_run posts are sent per run (pages first). Anything over
the cap raises SinkDeferred, so it is not marked seen and is sent on a later
run. A deferral is not ERROR: on a Patch Tuesday the backlog drains over the
next few runs (every 4 hours in a product repo).
"""
from __future__ import annotations

import os
from urllib.parse import urlparse

from .base import Sink, SinkDeferred, SinkError

ALLOWED_HOST_SUFFIXES = (".logic.azure.com", ".powerplatform.com", ".azure-api.net")


def build_card(p: dict) -> dict:
    head = "PAGE" if p["page"] else p["status"]
    facts = [
        {"title": "Status", "value": p["status"]},
        {"title": "Severity", "value": p["severity"]},
        {"title": "Confidence", "value": p["confidence"]},
        {"title": "Source", "value": p["source"]},
        {"title": "Component", "value": p["component_id"] or "-"},
        {"title": "Advisory", "value": p["advisory_id"] or "-"},
    ]
    actions = [{"type": "Action.OpenUrl", "title": "Advisory", "url": p["url"]}] if p.get("url") else []
    if p.get("run_url"):
        actions.append({"type": "Action.OpenUrl", "title": "Workflow run", "url": p["run_url"]})
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {"type": "TextBlock", "weight": "Bolder", "wrap": True, "text": f"[{head}] {p['title']}"[:300]},
                        {"type": "TextBlock", "wrap": True, "text": (p["summary"] or "")[:800]},
                        {"type": "FactSet", "facts": facts},
                    ],
                    "actions": actions,
                },
            }
        ],
    }


class TeamsSink(Sink):
    name = "teams"

    def __init__(self, options: dict, poster=None):
        super().__init__(options)
        self.env = options.get("webhook_env", "TEAMS_WEBHOOK_URL")
        self.max_posts = int(options.get("max_posts_per_run", 20))
        self.timeout = float(options.get("timeout_seconds", 15))
        self.posted = 0
        self._poster = poster  # injectable for tests

    def _url(self) -> str:
        url = os.environ.get(self.env, "").strip()
        if not url:
            raise SinkError(f"teams sink: environment variable {self.env} is not set")
        parsed = urlparse(url)
        if parsed.scheme != "https" or not (parsed.hostname or "").endswith(ALLOWED_HOST_SUFFIXES):
            raise SinkError("teams sink: webhook URL is not https on an allowed Workflows host")
        return url

    def emit(self, payload: dict, route: str) -> None:
        if self.posted >= self.max_posts:
            raise SinkDeferred("teams sink: max_posts_per_run reached; deferred to the next run")
        url = self._url()
        body = build_card(payload)
        try:
            if self._poster is not None:
                status = self._poster(url, body)
            else:
                import requests

                status = requests.post(url, json=body, timeout=self.timeout).status_code
        except Exception as exc:  # network errors of any kind
            raise SinkError(f"teams sink: post failed: {type(exc).__name__}") from exc
        if not (200 <= int(status) < 300):
            raise SinkError(f"teams sink: HTTP {status}")
        self.posted += 1
