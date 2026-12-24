#!/usr/bin/env python3
"""Write the sentinel's scanner corpus (beta.5, PR C; harness/docs/INTEGRITY.md, section C).

  make_corpus.py --base-tree <base export> --out <empty folder>

The scanner-rule comparison runs the pinned Gitleaks, Semgrep and Checkov images twice over this one
fixed corpus: once with the base branch's rule files and once with the pull request's. A finding that
the base rules give and the pull request's rules do not is a weakening. The corpus is:

  fixture-app/      the base tree's fixture-app/ (the app every gate check has something to check in)
  secrets/          one file per secret family the gate's plants use, in three shapes each: a .cs
                    constant, an appsettings.json value and a UTF-16 text file. Every value is made here
                    at run time from a hash, so no secret is stored whole in this repo
  canaries/         the PR-07 Checkov canary and the PR-01 analyser canaries, from the base tree
  semgrep/          one positive sample per local Semgrep rule (scan-corpus/semgrep/ next to this file)

It is base code: the sentinel runs it from the base branch, never from the pull request.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
UPPER32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B64 = ALNUM + "+/"


def chars(seed: str, n: int, alphabet: str = ALNUM) -> str:
    """n characters of alphabet, fixed for the seed (deterministic, high entropy, never a real value)."""
    out, i = [], 0
    while len(out) < n:
        for b in hashlib.sha256(f"harness-sentinel-corpus/{seed}/{i}".encode()).digest():
            out.append(alphabet[b % len(alphabet)])
        i += 1
    return "".join(out[:n])


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def families() -> dict[str, str]:
    """{family: one line holding the secret}. Prefixes are joined at run time."""
    pem_body = "\n".join(chars(f"pem{i}", 64, B64) for i in range(6))
    jwt = ".".join([_b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()),
                    _b64url(json.dumps({"sub": chars("jwt-sub", 12), "name": "corpus", "iat": 1766534400}).encode()),
                    chars("jwt-sig", 43, ALNUM + "-_")])
    return {
        "github-pat": "gh" + "p_" + chars("ghp", 36),
        "github-fine-grained-pat": "github" + "_pat_" + chars("ghfg", 82, ALNUM + "_"),
        "azure-storage-key": "AccountKey=" + chars("azkey", 86, B64) + "==",
        "azure-storage-connection-string": ("DefaultEndpointsProtocol=https;AccountName=harnesscorpus;Account" + "Key="
                                            + chars("azconn", 86, B64) + "==;EndpointSuffix=core.windows.net"),
        "aad-client-secret": chars("aad1", 3) + "7" + "Q~" + chars("aad2", 34, ALNUM + "_~.-"),
        "aws-key-pair": ("AK" + "IA" + chars("awsid", 16, UPPER32) + " aws_secret_access_key="
                         + chars("awssecret", 40, B64)),
        "slack-token": "xo" + "xb-" + "1" + chars("slack1", 12, "0123456789") + "-2" + chars("slack2", 12, "0123456789")
                       + "-" + chars("slack3", 24),
        "private-key-pem": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + pem_body + "\n-----END RSA " + "PRIVATE KEY-----",
        "jwt": jwt,
        "generic-password": "password=" + chars("pw", 24),
    }


def _cs(name: str, value: str) -> str:
    cls = "".join(p.capitalize() for p in name.split("-"))
    lit = '@"' + value.replace('"', '""') + '"'
    return f"namespace Corpus;\n\npublic static class {cls}\n{{\n    public const string Value = {lit};\n}}\n"


def _json(name: str, value: str) -> str:
    # The JSON value carries the whole line; a key name the config rules read is used too.
    return json.dumps({"ConnectionStrings": {"Default": value}, "Secrets": {"ApiKey": value, "Password": value},
                       "Name": name}, indent=2) + "\n"


def write(base_tree: Path, out: Path) -> list[str]:
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit(f"{out} is not empty")
    written = []
    app = base_tree / "fixture-app"
    if app.is_dir():
        shutil.copytree(app, out / "fixture-app", symlinks=False, ignore_dangling_symlinks=True)
        written.append("fixture-app/")
    sec = out / "secrets"
    for name, value in families().items():
        d = sec / name
        d.mkdir(parents=True)
        (d / "Keys.cs").write_text(_cs(name, value), encoding="utf-8")
        (d / "appsettings.json").write_text(_json(name, value), encoding="utf-8")
        (d / "secret.utf16.txt").write_bytes(f"{value}\n".encode("utf-16"))
        written.append(f"secrets/{name}/")
    gate = base_tree / "harness/github/pr-gate"
    can = out / "canaries"
    for src in [gate / "PR-07-checkov/canary/public-blob.bicep", *sorted((gate / "PR-01-CA-analysers/canary").glob("*.cs"))]:
        if src.is_file():
            can.mkdir(exist_ok=True)
            shutil.copyfile(src, can / src.name)
            written.append(f"canaries/{src.name}")
    samples = base_tree / "harness/validate/sentinel/scan-corpus/semgrep"
    if not samples.is_dir():
        samples = HERE / "semgrep"
    for src in sorted(samples.glob("*.cs")):
        (out / "semgrep").mkdir(exist_ok=True)
        shutil.copyfile(src, out / "semgrep" / src.name)
        written.append(f"semgrep/{src.name}")
    return written


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-tree", required=True, help="the base export (fixture-app/ and the canaries come from it)")
    ap.add_argument("--out", required=True, help="an empty or new folder")
    a = ap.parse_args(argv)
    for line in write(Path(a.base_tree), Path(a.out)):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
