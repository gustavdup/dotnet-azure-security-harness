"""Reader tokens for the nightly: which one to use, cleaned, and plain messages when GitHub refuses it.

One fine-grained personal access token (or a GitHub App) with the read-only permissions in
READER_PERMISSIONS (SETUP-GUIDE 1.2) is enough for every reader in the nightly. Store it as BASELINE_TOKEN (or ESTATE_READER_TOKEN); each reader uses the
first one that is set, then the job token:

    EST-07       ESTATE_READER_TOKEN, then BASELINE_TOKEN, then the job token
    GH-BASELINE  BASELINE_TOKEN, then ESTATE_READER_TOKEN, then the job token

The estate jobs in the harness repo (3.4.0) read other repos and the organisation, which the job
token cannot. Each has its own narrow token, then the job token (which then reports what it cannot read):

    EST-09, GH-ORG  ESTATE_GITHUB_TOKEN (estate-github.yml: organisation Members and Administration
                    read, Contents read on the repos in estate.yml `repos`)
    EST-05          ESTATE_DEPLOYMENTS_TOKEN (estate-azure.yml, environment harness-estate:
                    Deployments read on the repos in estate.yml `repos`)

A secret pasted with a trailing newline or spaces is cleaned before use (surrounding whitespace is
never part of a GitHub token). When GitHub still refuses it, the check reports ERROR with a message
that says what to do, never a bare exception name, and never the token or the request headers.
"""
from __future__ import annotations

READER_NAMES = ("ESTATE_READER_TOKEN", "BASELINE_TOKEN")
JOB_TOKEN = "the job token"
ORDER = {
    "EST-07": ("ESTATE_READER_TOKEN", "BASELINE_TOKEN"),
    "GH-BASELINE": ("BASELINE_TOKEN", "ESTATE_READER_TOKEN"),
    "EST-05": ("ESTATE_DEPLOYMENTS_TOKEN",),
    "EST-09": ("ESTATE_GITHUB_TOKEN",),
    "GH-ORG": ("ESTATE_GITHUB_TOKEN",),
}


class TokenRejected(Exception):
    """GitHub refused a token secret (401), or the secret cannot be sent as a header at all.
    str(exc) is the plain message for the check's detail; it never contains the token."""


def clean(value) -> str:
    """The token without surrounding whitespace (a pasted newline, a space, a carriage return)."""
    return str(value or "").strip()


def header_safe(token: str) -> bool:
    """False when the token still holds characters an HTTP header cannot carry (for example a
    line break in the middle, from a paste of two lines)."""
    return bool(token) and all(33 <= ord(ch) <= 126 for ch in token)


def pick(env, check: str, job_token_var: str = "GH_API_TOKEN") -> tuple[str, str]:
    """(name, cleaned token) for a check: the first secret in its order that is set, else the job
    token from `job_token_var` (or GITHUB_TOKEN). name is the secret name or JOB_TOKEN."""
    for name in ORDER.get(check, READER_NAMES):
        tok = clean(env.get(name))
        if tok:
            return name, tok
    return JOB_TOKEN, clean(env.get(job_token_var) or env.get("GITHUB_TOKEN"))


# The reader token's repository permissions, all read-only (SETUP-GUIDE 1.2 is the same list):
# Contents for CODEOWNERS (codeowners.floor), Webhooks for GH-ACCESS. On an organisation repo also
# the organisation permission Administration: read (two-factor row, GH-ACCESS apps).
READER_PERMISSIONS = ("Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, "
                      "Secrets (names only, repo-baseline secrets.self_improve), "
                      "Code scanning alerts, Secret scanning alerts and Dependabot alerts")


# The estate jobs' tokens are environment secrets (3.4.0 S14): a repo secret of the same name is not
# what the job reads, and would hand the token to every workflow of the repo.
ENV_SECRETS = {
    "ESTATE_GITHUB_TOKEN": ("harness-main", "organisation Members and Administration read, repository Contents read on the harness repo "
                            "and the repos in .harness/estate.yml `repos`"),
    "ESTATE_DEPLOYMENTS_TOKEN": ("harness-estate", "repository Deployments read on the repos in .harness/estate.yml `repos`"),
}


def _set_command(name: str) -> str:
    env = ENV_SECRETS.get(name)
    return f"gh secret set {name} --env {env[0]}" if env else f"gh secret set {name}"


def rejected_message(name: str) -> str:
    if name == JOB_TOKEN:
        return "GitHub rejects the job token (unexpected; re-run the workflow)"
    if name in ENV_SECRETS:
        env, perms = ENV_SECRETS[name]
        return (f"{name} is set but GitHub rejects it: copy it again and re-run `{_set_command(name)}` (an "
                f"environment secret of {env}, never a repo secret; a fine-grained token with read-only {perms}; "
                "SETUP-GUIDE 2.12 and Appendix B)")
    return (f"{name} is set but GitHub rejects it: copy it again and re-run `gh secret set {name}` "
            f"(one fine-grained token with read-only {READER_PERMISSIONS} serves every reader; "
            "harness/README.md, \"Reader tokens\")")


def unusable_message(name: str) -> str:
    if name == JOB_TOKEN:
        return "the job token cannot be sent as a header (unexpected; re-run the workflow)"
    return (f"{name} is set but holds characters a header cannot carry (a line break inside it?): copy it "
            f"again and re-run `{_set_command(name)}`")
