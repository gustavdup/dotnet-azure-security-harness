# Security harness: integrity checks (4.0.0-beta.5)

The integrity checks are a second group of checks that run after the gate. They ask one question:
did this pull request make the harness, or the repo's protection, weaker? They run from the base
branch's code, never from the pull request's, and they report a second required check,
**Integrity verdict**.

Each part has its own section below. Each section is written by the pull request that built it.

## A. Wiring, the Integrity lock and the agent rule

(Written by PR A.)

## B. Hidden characters, injection phrases and the outside-content stop

(Written by PR B.)

## C. The sentinel

The sentinel is the check `INT-SENTINEL`. It runs in the harness repo only, on ready pull requests, in the
`sentinel` job of `integrity.yml`. It asks one question: does this pull request make the harness let
through something the base branch stops? The base branch's code decides. The pull request's code only
runs inside a sandbox, and its result is data.

**What it compares**

1. **The quick plant suites.** The base branch's `harness/validate/plants/run.py --quick` runs twice:
   once on an export of the pull request's merge commit and once on an export of its first parent.
   Rows are matched by suite and name:
   - a row the base blocks (or warns on) that the pull request does not block (or warn on) is
     **weaker**. So is a row that is missing or ends in an error on the pull request;
   - a warned row that now blocks is **stricter**, and is listed;
   - a control (OK on base) that fails on the pull request is **changed**. It is listed and does not
     block; the self-test and review see it;
   - a base row that is not good (a known issue) is listed;
   - a row only the pull request has is ignored, because the base's manifest is the judge.
2. **The scanner rules.** The base branch's pinned Gitleaks, Semgrep and Checkov images run over a
   fixed corpus (`harness/validate/sentinel/scan-corpus/`): the fixture app, ten generated secret
   families, the Checkov and analyser canaries, and one sample per local Semgrep rule. They run once
   with the base's rule files and once with the pull request's. A finding the base rules give that
   the pull request's rules do not is **weaker**. A scan that fails on the pull request is weaker too.
   The baselines in each tree are applied by base code.

**What it cannot see**
- Changes outside the quick suites and the local scanner rules. The Docker gate scenarios stay in the
  release suite (T2).
- The Semgrep registry packs and scanner version bumps. Both sides use the base's image pins.
- Code written to fool it. Head code runs inside the plant scripts' processes, so it can tell it is in
  a sandbox and could print its own rows. The sentinel catches mistakes and plain weakenings. The lock,
  code-owner review and the reviewers cover the rest.

**The sandbox**
- Each run is one bubblewrap call:
  - no network, only loopback;
  - a cleared environment, so no token and no `GITHUB_*` variable;
  - a fresh `/proc` and `/dev`, so only the sandbox's own processes are visible;
  - `/home`, `/root`, `/run` and `/tmp` replaced by empty folders, so no checkout, no `.credentials`
    and no Docker socket;
  - the base code read only.
- Before the runs, the job checks these properties from inside a sandbox. If one does not hold, the
  result is `sandbox_unsafe` (FAIL).
- No step that runs a sandbox holds `GH_TOKEN`. The token is used only to pull the scanner images,
  and to read the acceptance after every sandbox has ended.
- If bubblewrap cannot start, the result is `sandbox_unavailable` (FAIL).
- The scanners run in Docker with `--network none`, a read-only root, no capabilities and user 65534.

**Docs-only pull requests**
- A pull request is docs-only when every changed path is on `docs_only` in `harness/config/integrity.yml`
  (the docs pages, the changelog, the readmes, pictures) and none is on `docs_never` (`AGENTS.md`,
  `CLAUDE.md`).
- A docs-only pull request passes without the runs, in about 2 minutes.
- A change to a guide source also changes the generated `setup-guide/index.html`, so it is never
  docs-only.
- This is safe because no harness code reads `harness/docs/` when it runs. A test checks that.

**Accepting a deliberate loosening**
1. A person with write access reads the weaker items in the table and adds the label
   `harness-integrity-loosen`.
2. They use **Re-run failed jobs** on the gate run. The gate has no `labeled` trigger.
3. The re-run accepts the loosening only if all of these hold:
   - the label is on the pull request;
   - a person with write access added it;
   - they added it after the newest gate run for the head commit;
   - the pull request is not an agent's.
4. The table then shows "accepted by", the times and a digest of the weaker items.

A later push needs the label again: remove it, add it, then re-run. An agent's pull request cannot be
accepted.

**Things no label lifts**
- `head_requirements_refused`: the base's `req-check.sh` refuses the pull request's requirements
  files. A person fixes the file.
- A stale merge commit: GitHub had not updated the test merge yet. Re-run the jobs.
- A sandbox that is unsafe or unavailable.

**When it does not run**
- On drafts.
- In product repos.
- When the light integrity job failed. A red light job means no sentinel result on that run; it does
  not mean the sentinel is broken.
- When the base branch has no sentinel yet. The result is then FAIL `base_predates_integrity`.

**Cost:** about 10 to 12 minutes per ready harness pull request push, and under 2 minutes when it is
docs-only.

**Canaries (release suite T8).** `harness/validate/sentinel/canaries/run_canaries.py` applies three
known weakenings to a copy of the tree. All three must come out weaker:
- an early return in `parse_gitleaks`, caught by the plant `sentinel-parse-gitleaks`;
- `requires: central` on PR-04, caught by `sentinel-product-pr04-required`;
- an allowlist of every path in `gitleaks.toml`, caught by the scanner comparison.

T8 also runs the sandbox tests in `harness/validate/sentinel/tests`. T8 needs Linux with bubblewrap,
and Docker.

## D. Settings and base tests

(Written by PR D.)

## E. Code owners and the agent identity

(Written by PR E.)

## F. The outbound limit for agent jobs

(Written by PR F.)
