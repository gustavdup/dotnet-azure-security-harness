"""UptimeRobot heartbeat sink. STUB: interface only.

Intended behaviour: on run completion (close), send one GET to the heartbeat
URL in an environment variable (default UPTIMEROBOT_HEARTBEAT_URL), so
UptimeRobot alerts if the watch (every 4 hours) stops running. It should ping only when
the run itself completed, including runs with ERROR feeds, because ERROR is
reported separately. emit() does nothing for this sink.
"""
from __future__ import annotations

from .base import Sink


class UptimeRobotHeartbeatSink(Sink):
    name = "uptimerobot_heartbeat"
    implemented = False

    def emit(self, payload: dict, route: str) -> None:
        return None

    def close(self, run_summary: dict) -> None:
        raise NotImplementedError("uptimerobot_heartbeat sink is a stub")
