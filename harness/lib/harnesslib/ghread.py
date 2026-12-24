"""Read-only GitHub API helpers for checks that read pull request facts (4.0.0-beta.5). Core: the
agent-PR rule (prclass) and the add-on's checks import them from here. Every failure is ApiError, and
every caller treats ApiError as fail closed."""
from __future__ import annotations


class ApiError(Exception):
    """A GitHub read failed or was not complete: every caller treats it as fail closed."""


def get(gh, path: str, params: dict | None = None):
    """One GET; any failure is ApiError."""
    from .selfimprove import gh as ghmod
    if gh is None:
        raise ApiError(f"GET {path}: no GitHub client")
    try:
        return gh.request("GET", path, params=params)
    except ghmod.GitHubError as exc:
        raise ApiError(f"GET {path.split('?')[0]}: HTTP {exc.status}") from None
    except Exception as exc:  # noqa: BLE001 - any client failure fails closed
        raise ApiError(f"GET {path.split('?')[0]}: {type(exc).__name__}") from None


def pages(gh, path: str, max_pages: int, key: str | None = None, per_page: int = 100, params: dict | None = None) -> list:
    """Every item of a list, page by page. More than max_pages pages is ApiError (the rest was not
    read, and it may be what matters: PR324-S3)."""
    items: list = []
    for page in range(1, max_pages + 2):
        if page > max_pages:
            raise ApiError(f"GET {path}: more than {max_pages} pages; the rest of the list was not read")
        data = get(gh, path, {**(params or {}), "per_page": per_page, "page": page})
        batch = data.get(key) if key and isinstance(data, dict) else data
        if not isinstance(batch, list):
            raise ApiError(f"GET {path}: not a list")
        items += [i for i in batch if isinstance(i, dict)]
        if len(batch) < per_page:
            return items
    return items


def parse_time(value):
    """A GitHub timestamp as an aware datetime, or None."""
    from datetime import datetime, timezone
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
