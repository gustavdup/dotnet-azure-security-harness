#!/usr/bin/env python3
"""Writes an ARM deployment parameters file (3.4.0, used by the GitHub part's steps).

  deploy_params.py OUT NAME:TYPE=VALUE ...

TYPE: str, int, bool (yes or true is true), csv (a,b -> ["a", "b"]), json (a JSON value), file (the
text of the file VALUE names: a long value never goes through the command line).
The file is created with mode 600 (values may name contacts in other steps). Standard library only.
"""
from __future__ import annotations

import json
import os
import sys


def value(kind: str, text: str):
    if kind == "str":
        return text
    if kind == "int":
        return int(text)
    if kind == "bool":
        return text in ("yes", "true")
    if kind == "csv":
        return [x.strip() for x in text.split(",") if x.strip()]
    if kind == "json":
        return json.loads(text)
    if kind == "file":
        with open(text, encoding="utf-8") as fh:
            return fh.read()
    raise SystemExit(f"deploy_params: unknown type {kind}")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    params = {}
    for arg in argv[2:]:
        head, _, text = arg.partition("=")
        name, _, kind = head.partition(":")
        params[name] = {"value": value(kind or "str", text)}
    fd = os.open(argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
                   "contentVersion": "1.0.0.0", "parameters": params}, fh, indent=1)
    os.chmod(argv[1], 0o600)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
