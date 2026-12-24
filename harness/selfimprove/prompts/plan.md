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
issue cannot be fixed inside the allowed paths, say so in one sentence and stop. The agent-added
registry: $registry_rules In the plan, the added date is the date the code step is given (the code
step may run days after this plan, so write no literal date). Say whether the change makes
an existing check stricter. A new-gate plan never changes an existing harness file: it plans a new
module in harness/lib/harnesslib/ and new entries in the extension points (harness/config/checks.yml,
harness/config/job-images.yml, harness/config/agent-added.yml; an existing entry is never changed), and
says that a person wires the new module into a workflow. Never plan
to switch a test off in any form (commented out, `#if`, a class made non-public or abstract, a build
setting): every test of the base commit must still run. Never plan a secret detection (Gitleaks) rule or a licence list change. At most 600 words.
