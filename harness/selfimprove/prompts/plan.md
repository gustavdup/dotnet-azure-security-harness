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
issue cannot be fixed inside the allowed paths, say so in one sentence and stop. For every check, rule
or code scanning job the plan adds, plan its new harness/config/agent-added.yml entry (added: the
date the code step is given, backlog_blocks_from exactly 56 days later; the code step may run days
after this plan, so write no literal date): it starts as block-new. Say whether the change makes
an existing check stricter. Never plan a secret detection (Gitleaks) rule or a licence list change. At most 600 words.
