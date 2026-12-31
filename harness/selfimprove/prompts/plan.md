$rules

Task: write the implementation plan for the issue in the quoted data. A person approves this plan
and a coding agent follows it. You may read the repository checkout (read only); you cannot change
it.

Write markdown with exactly these parts:
1. Suspected cause: one paragraph, marked as a proposal.
2. Approach: numbered steps, each naming the files it touches. Stay inside these paths: $allowed_paths.
3. Tests: which tests prove the fix, and where they go.
4. Risks: what could break, and how the gate would show it.

Never plan to weaken, skip or suppress a check, or edit harness settings. Plan a workflow change only
for a workflow the allowed paths name, and only as additions: listed, pinned actions, no `run:` step,
no secrets, nothing removed (harness/config/agent-workflow-actions.yml). If the
issue cannot be fixed inside the allowed paths, say so in one sentence and stop. Beta checks:
$beta_rules In the plan, the added date is the day the code step writes the file (the code step may
run days after this plan, so write no literal date). Say whether the change makes an existing check
stricter. A new-gate plan never changes an existing harness file: it plans a new beta check (new
files under harness/beta/ only, as above), and says that it only warns until a person graduates it.
Never plan
to switch a test off in any form (commented out, `#if`, a class made non-public or abstract, a build
setting): every test of the base commit must still run. Never plan a secret detection (Gitleaks) rule or a licence list change. At most 600 words.
