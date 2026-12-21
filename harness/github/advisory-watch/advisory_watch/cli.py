"""Command line entry point: python -m advisory_watch [options]."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import date
from pathlib import Path

from .http import Http
from .manifest import ConfigError, load_manifest, load_yaml
from .rules import load_rules
from .runner import EXIT_CONFIG, RunOptions, run, write_result_file
from .sinks import build_sinks
from .tracking import load_decisions

HERE = Path(__file__).resolve().parent.parent


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="advisory-watch", description=__doc__)
    ap.add_argument("--config", default=str(HERE / "config.yml"))
    ap.add_argument("--manifest", default=None, help="defaults to config 'manifest'")
    ap.add_argument("--rules", default=None, help="alert-routes.yml (its advisory_watch section); defaults to config 'alert_routes'")
    ap.add_argument("--state-dir", default=None, help="defaults to config 'state_dir'")
    ap.add_argument("--baseline", action="store_true", help="seed the state from current feeds without alerting")
    ap.add_argument(
        "--baseline-if-missing",
        action="store_true",
        help="if the state file (or a feed's state) is missing, seed it without alerting and raise one ERROR alert. Use in CI.",
    )
    ap.add_argument("--sink", action="append", help="override configured sinks, e.g. --sink stdout (repeatable)")
    ap.add_argument("--feed", action="append", help="run only these feeds (repeatable)")
    ap.add_argument("--result-file", default=None, help="write the harness key-value result file here")
    ap.add_argument("--summary-json", default=None, help="also write the run summary as JSON here")
    ap.add_argument("--decisions", default=None, help="advisory-decisions.yml: decided matches stop escalating")
    ap.add_argument("--open-items", default=None, help="write the open advisory items (for the notify step) here")
    ap.add_argument("--tracked-file", default=None,
                    help="the tracked items (fixed due times), saved after every run; defaults to tracked.json in the state dir")
    return ap.parse_args(argv)


_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def estate_owner(cfg: dict, env=os.environ) -> bool:
    """3.3.1 (K2): does this repo track the estate components (scope: estate)?

    config.yml estate_owner_repo names the one repo (owner/name) that does; the harness's copy of
    config.yml is the one every product repo runs, so the setting is estate-wide. Empty (the
    default): the harness repo (HARNESS_CENTRAL=1, set by the workflow from GitHub's own contexts).
    A local run with neither GITHUB_REPOSITORY nor HARNESS_CENTRAL tracks everything."""
    name = str(cfg.get("estate_owner_repo") or "").strip()
    if name and not _REPO.match(name):
        raise ConfigError(f"config.yml: estate_owner_repo {name!r} must be owner/name (or empty: the harness repo)")
    here = env.get("GITHUB_REPOSITORY", "").strip()
    central = env.get("HARNESS_CENTRAL", "").strip()
    if name:
        return here.lower() == name.lower() if here else True
    if central:
        return central == "1"
    return not here


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        cfg_path = Path(args.config)
        cfg = load_yaml(cfg_path)
        base = cfg_path.parent
        manifest = load_manifest(Path(args.manifest) if args.manifest else base / cfg.get("manifest", "stack-manifest.yml"))
        if "paging_rules" in cfg:
            raise ConfigError("config.yml: paging_rules was replaced by alert_routes in 3.3.0 (the paging rules are the "
                              "advisory_watch section of alert-routes.yml). Write `alert_routes: ../../config/alert-routes.yml`")
        rules = load_rules(Path(args.rules) if args.rules else base / cfg.get("alert_routes", "../../config/alert-routes.yml"))
        state_dir = Path(args.state_dir) if args.state_dir else base / cfg.get("state_dir", ".state")
        sink_cfgs = cfg.get("sinks") or []
        if args.sink:
            by_type = {s.get("type"): s for s in sink_cfgs}
            sink_cfgs = [by_type.get(t, {"type": t}) for t in args.sink]
        sinks = build_sinks(sink_cfgs)
        feeds = cfg.get("feeds") or {}
        if not isinstance(feeds, dict) or not feeds:
            raise ConfigError("config needs a 'feeds' mapping")
        if args.feed:
            unknown = set(args.feed) - set(feeds)
            if unknown:
                raise ConfigError(f"unknown --feed {sorted(unknown)}")
            feeds = {k: {**v, "enabled": True} for k, v in feeds.items() if k in args.feed}
        opts = RunOptions(
            check_id=str(cfg.get("check_id", "advisory-watch")),
            baseline=args.baseline,
            baseline_if_missing=args.baseline_if_missing,
            feeds=feeds,
            result_file=Path(args.result_file) if args.result_file else None,
            decisions=load_decisions(Path(args.decisions) if args.decisions else None, date.today()),
            open_items_file=Path(args.open_items) if args.open_items else None,
            tracked_file=Path(args.tracked_file) if args.tracked_file else None,
            estate_owner=estate_owner(cfg),
        )
        http_cfg = cfg.get("http") or {}
        http = Http(timeout=float(http_cfg.get("timeout_seconds", 30)), retries=int(http_cfg.get("retries", 2)),
                    max_bytes=int(http_cfg.get("max_response_mb", 64)) * 1024 * 1024,
                    deadline=float(http_cfg.get("deadline_seconds", 120)))
        code, summary = run(manifest, rules, state_dir / "state.json", sinks, http, opts)
    except ConfigError as exc:
        print(f"advisory-watch: configuration error: {exc}", file=sys.stderr)
        # The watch's own result names the reason (3.3.0 final review F4-9), not only the
        # aggregator's "no result" row. The check id may be what failed to load: default it.
        if args.result_file:
            write_result_file(Path(args.result_file), check_id="advisory-watch", status="ERROR", reason="configuration_error",
                              passed=0, total=0, new_findings=0, detail="".join(c if c.isprintable() else " " for c in str(exc))[:300])
        return EXIT_CONFIG
    if args.summary_json:
        Path(args.summary_json).write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    return code
