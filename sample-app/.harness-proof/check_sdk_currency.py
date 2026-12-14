"""Supplementary proof probe for the runtime-currency gate (P11).

None of gitleaks, semgrep, trivy or checkov checks the SDK pinned in global.json, so this probe
stands in for the harness's currency check during the local proof run. It reads global.json,
fetches the official .NET release index, and fails if the pinned SDK's channel is out of support
or the pin is older than the newest SDK patch in its feature band.

usage: python3 -I .harness-proof/check_sdk_currency.py <path to global.json>
exit code 0 = PASS, 1 = FAIL
"""
import json
import re
import sys
import urllib.request

INDEX = "https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json"


def strip_comments(text):
    return re.sub(r"^\s*//.*$", "", text, flags=re.M)


def main(path):
    pinned = json.loads(strip_comments(open(path, encoding="utf-8").read()))["sdk"]["version"]
    major_minor = ".".join(pinned.split(".")[:2])
    with urllib.request.urlopen(INDEX, timeout=30) as response:
        index = json.load(response)["releases-index"]
    channel = next((c for c in index if c["channel-version"] == major_minor), None)
    if channel is None:
        print(f"FAIL: SDK {pinned}: channel {major_minor} not in the release index")
        return 1

    problems = []
    if channel["support-phase"] in ("eol",):
        problems.append(f"channel {major_minor} is out of support (end of life {channel.get('eol-date')})")

    latest = channel["latest-sdk"]
    band = lambda v: (int(v.split(".")[2]) // 100)
    if band(latest) == band(pinned) and tuple(map(int, pinned.split("."))) < tuple(map(int, latest.split("."))):
        problems.append(f"pinned {pinned} is older than the latest patch {latest} in its feature band")
    elif band(latest) > band(pinned):
        problems.append(f"pinned {pinned} is in an older feature band than the latest SDK {latest}")

    if problems:
        print(f"FAIL: SDK {pinned}: " + "; ".join(problems))
        return 1
    print(f"PASS: SDK {pinned} (channel {major_minor}, {channel['support-phase']}, latest SDK {latest})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
