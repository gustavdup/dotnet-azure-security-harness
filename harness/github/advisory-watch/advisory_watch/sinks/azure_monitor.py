"""Azure Monitor Logs Ingestion API sink. STUB: interface only.

Intended behaviour (harness/README.md#alert-routes): write each payload as one row to a
custom Log Analytics table through a data collection rule, using the
ingest-only identity gh-harness-ingest via GitHub OIDC. Azure Monitor alert
rules on that table then page through action groups.

Expected options: endpoint_env (data collection endpoint URL), dcr_immutable_id_env,
stream_name. Auth: azure/login with OIDC, then a bearer token for
https://monitor.azure.com/. # VERIFY the API version and stream name when built.
"""
from __future__ import annotations

from .base import Sink


class AzureMonitorSink(Sink):
    name = "azure_monitor"
    implemented = False

    def emit(self, payload: dict, route: str) -> None:
        raise NotImplementedError("azure_monitor sink is a stub")

    def close(self, run_summary: dict) -> None:
        raise NotImplementedError("azure_monitor sink is a stub")
