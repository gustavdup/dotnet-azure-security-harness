$rules

Task: write the implementation plan for the issue in the quoted data. A person approves this plan
and a coding agent follows it. You may read the repository checkout (read only); you cannot change
it.

Write markdown with exactly these parts:
1. Suspected cause: one paragraph, marked as a proposal.
2. Approach: numbered steps, each naming the files it touches. Stay inside these paths: $allowed_paths.
3. Tests: which tests prove the fix, and where they go.
4. Risks: what could break, and how the gate would show it.

Never plan to weaken, skip or suppress a check, change a workflow, or edit harness settings. If the
issue cannot be fixed inside the allowed paths, say so in one sentence and stop. At most 600 words.
