#!/usr/bin/env python3
"""The serializedData of one GitHub-part dashboard (3.4.0, step github-dashboards).

  dashboard_definition.py OUT JSON --tenant T --subscription S --resource-group RG --workspace WS
      --name action-needed=NAME --name health=NAME --name prs-actions=NAME --name azure-entra=NAME
      [--daily-watch OWNER/A,OWNER/B] [--estate-repo OWNER/REPO]

Reads a dashboard JSON written by ../dashboards/build_dashboard.py, replaces its markers and writes it
to OUT as compact JSON (mode 600). github/dashboards.bicep takes the result as a parameter and passes
it straight to serializedData: Azure Resource Manager refuses any string a template function makes
that is longer than 131072 characters, and Harness health is longer, so the replacements are made
here and not with replace() in the template. The markers:

  harness-default-tenant, harness-default-subscription    the tenant and subscription
  harness-default-workspace                                 the workspace resource id
  https://portal.azure.com/#harness-dashboard-<key>         the portal URL of each of the four dashboards
  'harness-daily-watch-repos'                               'owner/a','owner/b' (DAILY_WATCH_REPOS), or nothing
  'harness-estate-repo'                                     'owner/repo' in lower case (ESTATE_REPO), or nothing

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

KEYS = ("action-needed", "health", "prs-actions", "azure-entra")
PORTAL = "https://portal.azure.com"
DAILY_WATCH_MARKER = "'harness-daily-watch-repos'"
ESTATE_REPO_MARKER = "'harness-estate-repo'"
# The limit Azure Resource Manager puts on a string a template function makes (estate/dashboard.bicep
# still replaces its markers in the template: tests/test_grafana_dashboard.py keeps azure-entra under it).
ARM_STRING_LIMIT = 131072


def link_marker(key: str) -> str:
    return f"{PORTAL}/#harness-dashboard-{key}"


def resource_id(sub: str, rg: str, provider: str, name: str) -> str:
    return f"/subscriptions/{sub}/resourceGroups/{rg}/providers/{provider}/{name}"


def definition(dashboard: dict, *, tenant: str, subscription: str, resource_group: str, workspace: str,
               names: dict[str, str], daily_watch: list[str] | None = None, estate_repo: str = "") -> str:
    """The compact JSON with every marker replaced (the replacements github/dashboards.bicep made up to 3.4.0)."""
    missing = [k for k in KEYS if not names.get(k)]
    if missing:
        raise ValueError(f"no dashboard name for {', '.join(missing)}")
    text = json.dumps(dashboard, separators=(",", ":"), ensure_ascii=False)
    pairs = [("harness-default-tenant", tenant), ("harness-default-subscription", subscription),
             ("harness-default-workspace",
              resource_id(subscription, resource_group, "Microsoft.OperationalInsights/workspaces", workspace))]
    pairs += [(link_marker(k), f"{PORTAL}/#@{tenant}/resource"
               + resource_id(subscription, resource_group, "Microsoft.Dashboard/dashboards", names[k])) for k in KEYS]
    # Repo names hold letters, digits, '.', '_', '-' and one '/': never a quote.
    repos = [r.strip() for r in (daily_watch or []) if r.strip()]
    for r in repos + ([estate_repo] if estate_repo else []):
        if "'" in r or '"' in r or "\\" in r:
            raise ValueError(f"not a repo name: {r!r}")
    pairs += [(DAILY_WATCH_MARKER, ",".join(f"'{r}'" for r in repos)),
              (ESTATE_REPO_MARKER, f"'{estate_repo.lower()}'" if estate_repo else "")]
    for marker, value in pairs:
        text = text.replace(marker, value)
    return text


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("out")
    ap.add_argument("json")
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--subscription", required=True)
    ap.add_argument("--resource-group", required=True)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--name", action="append", default=[], help="KEY=NAME, once per dashboard")
    ap.add_argument("--daily-watch", default="")
    ap.add_argument("--estate-repo", default="")
    a = ap.parse_args(argv)
    names = dict(n.split("=", 1) for n in a.name)
    with open(a.json, encoding="utf-8") as fh:
        dashboard = json.load(fh)
    text = definition(dashboard, tenant=a.tenant, subscription=a.subscription, resource_group=a.resource_group,
                      workspace=a.workspace, names=names, daily_watch=a.daily_watch.split(","),
                      estate_repo=a.estate_repo)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as exc:
        print(f"dashboard_definition: {exc}", file=sys.stderr)
        sys.exit(2)
