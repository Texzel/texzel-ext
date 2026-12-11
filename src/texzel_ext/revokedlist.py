"""The revocation list (`revoked.yaml`): reading it, and the rules about its `version` and `expires`.

This module has no Texzel imports on purpose. `tufkeys` reads the list from the signed update list with it, and a release tool can load `tufkeys` without
the rest of the SDK. The signature check of the plain index path (`index.parse_revoked`) stays in `index`.

Rules:

* `version` is a whole number from 1 that grows with each list.
* `expires` is a UTC date and time. It is required on the plain index path and optional when the list comes through the signed update list, because
  the TUF timestamp and snapshot chain already proves that the list is current (see `tufkeys.fetch_revoked`).
* An `expires` more than `MAX_EXPIRY_DAYS` (90) after the time the list was signed is refused. The signing time is the optional `signed` field of the
  list (inside the signed text). A list with no `signed` field is measured against the time of the check.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import yaml

DEFAULT_EXPIRY_DAYS = 30
MAX_EXPIRY_DAYS = 90


class RevokedError(Exception):
    """The revocation list is signed but cannot be used. The message is plain words for the Extensions page. This is never a reason to treat the list as empty."""


class RevokedExpired(RevokedError):
    """The list ran past its `expires`. A mirror may be holding back a newer list."""


class RevokedOldFormat(RevokedError):
    """The list is in the old format (a list of `revoked` entries only): no `version` and no `expires`. It is refused, because a list that never expires cannot stop a freeze."""


class RevokedTooLong(RevokedError):
    """The list asks to be trusted for more than 90 days after it was signed."""


def parse_time(value, field: str = "expires") -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise RevokedError(f"revoked.yaml: `{field}` is {value!r}. Write it like 2026-12-30T00:00:00Z.") from None
    if not isinstance(value, datetime):
        raise RevokedError(f"revoked.yaml: `{field}` must be a date and time like 2026-12-30T00:00:00Z (a date alone is not enough).")
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def version_of(text: str) -> int | None:
    """The `version` of a list text, or None when it has none that can be read."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    version = doc.get("version") if isinstance(doc, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) and version >= 1 else None


def read_revoked(text: str, *, now: datetime | None = None, min_version: int = 0, expires_required: bool = True) -> list[dict]:
    """The entries of a revocation list whose signature is already checked (by minisign, or by the TUF chain). Raises `RevokedError` or a subclass for a list
    in the old format, with a bad `version`, `expires` or `signed`, an `expires` more than 90 days after signing, an expired list, or a `version` below `min_version`."""
    now = now or datetime.now(timezone.utc)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RevokedError("revoked.yaml cannot be read as YAML.") from exc
    if not isinstance(doc, dict) or "version" not in doc or (expires_required and "expires" not in doc):
        raise RevokedOldFormat("revoked.yaml has no `version` and `expires`, so it is the old format and cannot be trusted to be fresh. "
                               "A maintainer signs a new list made with `index.new_revoked`, which has both.")
    if not isinstance(doc["version"], int) or isinstance(doc["version"], bool) or doc["version"] < 1:
        raise RevokedError("revoked.yaml: `version` must be a whole number from 1.")
    if "expires" in doc:
        expires = parse_time(doc["expires"])
        signed = parse_time(doc["signed"], "signed") if "signed" in doc else now
        if expires - min(signed, now) > timedelta(days=MAX_EXPIRY_DAYS):
            raise RevokedTooLong(f"revoked.yaml: `expires` ({expires:%Y-%m-%d}) is more than {MAX_EXPIRY_DAYS} days after the list was signed. "
                                 f"A list is valid for {MAX_EXPIRY_DAYS} days at most (30 is the default). A maintainer signs a new list with a nearer `expires`.")
        if now >= expires:
            raise RevokedExpired(f"The list of revoked extensions ran out on {expires:%Y-%m-%d %H:%M} UTC, so it may be old. "
                                 "Extension versions are not checked against it until a maintainer signs a fresh list.")
    if doc["version"] < min_version:
        raise RevokedError(f"The list of revoked extensions went back from version {min_version} to {doc['version']}. It is not used.")
    entries = doc.get("revoked") or []
    if not isinstance(entries, list):
        raise RevokedError("revoked.yaml: `revoked` must be a list of entries.")
    return list(entries)
