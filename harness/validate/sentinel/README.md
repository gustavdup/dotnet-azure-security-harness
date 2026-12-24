# Sentinel: add-on notes

This folder is part of the Integrity add-on. The user-facing description is section C of
`harness/docs/INTEGRITY.md`. This page holds the parts that would help someone plan around the
sentinel. They stay with the add-on (design-for-upstream rule 10).

## Limits
- **Head code knows it is being judged.** The pull request's code runs inside the plant scripts'
  processes, so it can tell it is in a sandbox and could print rows of its own making. The sentinel
  catches mistakes and plain weakenings. Code written to fool it is left to the lock and to review.
- **Only the quick suites and the local scanner rules are compared.** Registry packs, scanner
  versions and the Docker gate scenarios are outside it.
- **The self-check is defence in depth.** It runs the base venv with `python -I -S`, so no `.pth`
  file can answer for it. The bubblewrap arguments give the real properties.

## Canaries (release suite T8)
`canaries/run_canaries.py` applies three known weakenings to a copy of the tree. Each must come out
weaker:

| Patch | What it weakens | Caught by |
|---|---|---|
| `K-early-return.patch` | `parse_gitleaks` returns PASS early | the plant `sentinel-parse-gitleaks` |
| `K-requires-central.patch` | PR-04 gets `requires: central` | the plant `sentinel-product-pr04-required` |
| `K-gitleaks-allowlist.patch` | `gitleaks.toml` allowlists every path | the scanner-rule comparison |

Exit 0 means all three are caught. Exit 1 means one got through. Exit 2 means it could not run here:
it needs Linux, bubblewrap and Docker.

`tests/` holds the Linux sandbox tests:
- no network;
- no token, in the environment or in any `/proc/*/environ`;
- only the sandbox's own processes;
- no Docker socket and no home credentials;
- read-only code;
- a fork bomb stops at the timeout;
- the self-check, including a forged `.pth`.

T8 runs them. GitHub's runner image has no bubblewrap, so they are not in `harness/tests`.
