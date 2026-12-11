"""The Texzel extension key as a delegated role of the signed release list (docs/plan-updates.md, sections 6.1 and 9.5).

The release list is a TUF repository. Its `targets.json` delegates one role, `extensions-verified`, whose keys are the minisign keys that sign Verified
extensions and `revoked.yaml`. A key is rotated by a new `targets.json` that lists the new key, and a targets key that is lost is replaced by root. Either way
a server learns the new key from the list, and needs no release of its own.

Each key of the role is an Ed25519 TUF key that also carries `minisign_id`, the key id of the minisign key (16 hex characters, as `texzel ext keygen` prints
it). The raw key and the id together are the minisign public key, so the checks of `signing` and `index` stay as they are.

`keys_from_targets` only reads. The caller must already have checked `targets.json` through the chain from the shipped root (the server does this for every
update, and `fetch_keys` does it for a caller that has no TUF client). Both return a list that goes straight into `index.parse_revoked` and
`index.verify_artifact`.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import httpx
from tuf.api.exceptions import (
    BadVersionNumberError,
    DownloadError,
    DownloadHTTPError,
    ExpiredMetadataError,
    LengthOrHashMismatchError,
    RepositoryError,
    SlowRetrievalError,
    UnsignedMetadataError,
)
from tuf.api.metadata import Metadata, Targets
from tuf.ngclient import FetcherInterface
from tuf.ngclient import Updater as TufUpdater

from . import signing
from .revokedlist import RevokedError, read_revoked, version_of

ROLE = "extensions-verified"
REVOKED_TARGET = "ext/revoked.yaml"


class TufKeysError(Exception):
    """The key of the extension role cannot be had. The message is plain words. `rank` is how serious: 0 unreachable, 1 unreadable, 2 a refusal of the signed list."""

    def __init__(self, reason: str, rank: int = 0):
        super().__init__(reason)
        self.reason, self.rank = reason, rank


def keys_from_targets(targets: Metadata | bytes | str | Path) -> list[str]:
    """The minisign public keys (the base64 lines) of the `extensions-verified` role in an already verified `targets.json`."""
    try:
        md = targets if isinstance(targets, Metadata) else (Metadata.from_file(str(targets)) if isinstance(targets, Path) else Metadata.from_bytes(targets if isinstance(targets, bytes) else targets.encode()))
    except Exception as exc:  # noqa: BLE001  python-tuf raises a few kinds for a file that is not metadata
        raise TufKeysError("The signed update list cannot be read.", 1) from exc
    signed = md.signed
    if not isinstance(signed, Targets) or signed.delegations is None or not signed.delegations.roles or ROLE not in signed.delegations.roles:
        raise TufKeysError(f"The signed update list has no `{ROLE}` role, so it has no Texzel extension key.", 2)
    role = signed.delegations.roles[ROLE]
    if role.threshold != 1:
        raise TufKeysError(f"The `{ROLE}` role has a threshold of {role.threshold}. Only 1 can be checked, as a minisign signature is one signature.", 2)
    found: list[str] = []
    for keyid in role.keyids:
        key = (signed.delegations.keys or {}).get(keyid)
        minisign_id = (key.unrecognized_fields.get("minisign_id") if key else None) or ""
        if key is None or key.keytype != "ed25519" or key.scheme != "ed25519" or len(minisign_id) != 16:
            raise TufKeysError(f"Key {keyid[:12]} of `{ROLE}` is not an Ed25519 key with a `minisign_id`.", 2)
        try:
            # `keygen` prints the id with its bytes reversed (as minisign does), and the key line holds them in file order
            found.append(signing.public_key_line(bytes.fromhex(minisign_id)[::-1], bytes.fromhex(key.keyval["public"])))
        except (ValueError, KeyError) as exc:
            raise TufKeysError(f"Key {keyid[:12]} of `{ROLE}` cannot be read.", 2) from exc
    if not found:
        raise TufKeysError(f"The `{ROLE}` role lists no key.", 2)
    return found


class HttpFetcher(FetcherInterface):
    """httpx with a time limit on every request."""

    def __init__(self, timeout: float):
        self.timeout = timeout

    def _fetch(self, url: str) -> Iterator[bytes]:
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True) as c, c.stream("GET", url) as r:
                if r.status_code >= 400:
                    raise DownloadHTTPError(f"{url} answered {r.status_code}", r.status_code)
                yield from r.iter_bytes()
        except httpx.TimeoutException as exc:
            raise SlowRetrievalError(f"{url} did not answer in time") from exc
        except httpx.HTTPError as exc:
            raise DownloadError(f"{url}: {exc}") from exc


def _explain(exc: Exception) -> TufKeysError:
    if isinstance(exc, ExpiredMetadataError):
        return TufKeysError("The signed update list has run out of time, so it may be old. The Texzel extension key is not taken from it.", 2)
    if isinstance(exc, BadVersionNumberError):
        return TufKeysError("The signed update list went back to an older version, so it is not used.", 2)
    if isinstance(exc, LengthOrHashMismatchError):
        return TufKeysError("A file of the signed update list does not match it.", 2)
    if isinstance(exc, UnsignedMetadataError):
        return TufKeysError("The update list is not signed by the keys that this install trusts.", 2)
    if isinstance(exc, RepositoryError):
        return TufKeysError("The update list is not valid, so it is not used.", 2)
    if isinstance(exc, (SlowRetrievalError, DownloadError)):
        return TufKeysError("The update server did not answer.", 0)
    return TufKeysError("The update server sent an answer that cannot be read.", 1)


def fetch_keys(mirrors: tuple[str, ...] | list[str], root: bytes, cache: Path, *, timeout: float = 15, fetcher: FetcherInterface | None = None) -> list[str]:
    """Refresh the signed list from the first mirror that answers (the root in `root` is the start of trust every time) and return the extension keys in it.
    `cache` keeps the metadata between calls, so a list that goes back to an older version is refused. When no mirror gives a list that passes, the most serious reason is raised."""
    worst: TufKeysError | None = None
    for mirror in mirrors:
        metadata = cache / "metadata"
        metadata.mkdir(parents=True, exist_ok=True)
        mirror = mirror.rstrip("/")
        try:
            client = TufUpdater(metadata_dir=str(metadata), metadata_base_url=f"{mirror}/metadata/", target_dir=str(cache / "targets"), target_base_url=f"{mirror}/targets/",
                                fetcher=fetcher or HttpFetcher(timeout), bootstrap=root)
            client.refresh()
            return keys_from_targets(metadata / "targets.json")
        except TufKeysError as exc:
            err = exc
        except Exception as exc:  # noqa: BLE001  every fault of one mirror is that mirror's: the next one may be fine
            err = _explain(exc)
        if worst is None or err.rank > worst.rank:
            worst = err
    raise worst or TufKeysError("No mirror is set.", 0)


@dataclass(frozen=True)
class RevokedStatus:
    """The revocation list as `fetch_revoked` found it.

    `fresh` is True when the list was just confirmed through the signed update list (its timestamp and snapshot are current). When it is False the list is
    stale: `entries` are the last list that was confirmed (empty if none ever was, see `known`), `confirmed_at` is when that happened, and `reason` says in plain words why
    the check failed. A stale list still revokes (a revoked version stays revoked) and installed extensions keep running. Only a new install or update
    waits for a fresh list, and the Extensions page shows `notice()`."""

    entries: list[dict] = field(default_factory=list)
    fresh: bool = False
    confirmed_at: datetime | None = None
    version: int | None = None
    reason: str = ""

    @property
    def known(self) -> bool:
        """False when no list was ever confirmed on this install. Then an empty `entries` means nothing is known, not that nothing is revoked."""
        return self.confirmed_at is not None

    def days_stale(self, now: datetime | None = None) -> int | None:
        if self.confirmed_at is None:
            return None
        return max(0, ((now or datetime.now(timezone.utc)) - self.confirmed_at).days)

    def notice(self, now: datetime | None = None) -> str:
        """The words for the Extensions page. Empty when the list is fresh."""
        if self.fresh:
            return ""
        days = self.days_stale(now)
        if days is None:
            return f"Could not confirm the latest list of revoked extensions yet. {self.reason}".strip()
        return f"Could not confirm the latest list for {days} days. {self.reason}".strip()


_STATE = "revoked-state.json"


def _read_state(cache: Path) -> tuple[str, datetime] | None:
    try:
        data = json.loads((cache / _STATE).read_text())
        return str(data["text"]), datetime.fromisoformat(data["confirmed_at"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _write_state(cache: Path, text: str, confirmed_at: datetime) -> None:
    try:
        (cache / _STATE).write_text(json.dumps({"text": text, "confirmed_at": confirmed_at.isoformat()}))
    except OSError:
        pass  # the list is still fresh now; only the stale fallback of the next run is lost


def fetch_revoked(mirrors: tuple[str, ...] | list[str], root: bytes, cache: Path, *, timeout: float = 15, fetcher: FetcherInterface | None = None,
                  now: datetime | None = None, path: str = REVOKED_TARGET) -> RevokedStatus:
    """The official revocation list, as a TUF target of the `extensions-verified` role, checked by `tuf.ngclient` from the shipped `root`.

    Contract: this never raises for a fault of the network, the signed list or the file (an expired or replayed timestamp or snapshot, a bad signature, a
    list that went back, an unreachable mirror, a bad `revoked.yaml`). It returns a `RevokedStatus` instead, so a caller cannot stop an installed extension by
    mistake. `fresh` is True only when a mirror gave a complete, valid chain from the shipped root and the list passed `read_revoked`. Otherwise the status is
    stale and carries the last list that was confirmed in `cache` (the cache also makes a list that goes back to an older version a refusal).
    Expired metadata only blocks new installs and updates and shows `notice()`.

    Freshness comes from the TUF timestamp and snapshot, so the list's own `expires` is optional here (it is still obeyed, and capped at 90 days, when present).
    Changing the list needs a signature of the Texzel extension key on the role metadata."""
    now = now or datetime.now(timezone.utc)
    state = _read_state(cache)
    minimum = (version_of(state[0]) or 0) if state else 0
    worst: TufKeysError | None = None
    for mirror in mirrors:
        metadata = cache / "metadata"
        mirror = mirror.rstrip("/")
        try:
            metadata.mkdir(parents=True, exist_ok=True)
            client = TufUpdater(metadata_dir=str(metadata), metadata_base_url=f"{mirror}/metadata/", target_dir=str(cache / "targets"), target_base_url=f"{mirror}/targets/",
                                fetcher=fetcher or HttpFetcher(timeout), bootstrap=root)
            client.refresh()
            info = client.get_targetinfo(path)
            if info is None:
                raise TufKeysError("The signed update list has no list of revoked extensions.", 2)
            local = client.find_cached_target(info) or client.download_target(info)
            text = Path(local).read_text(encoding="utf-8")
            entries = read_revoked(text, now=now, min_version=minimum, expires_required=False)
            _write_state(cache, text, now)
            return RevokedStatus(entries, True, now, version_of(text))
        except TufKeysError as exc:
            err = exc
        except RevokedError as exc:
            err = TufKeysError(str(exc), 2)
        except Exception as exc:  # noqa: BLE001  every fault of one mirror is that mirror's: the next one may be fine
            err = _explain(exc)
        if worst is None or err.rank > worst.rank:
            worst = err
    reason = worst.reason if worst else "No mirror is set."
    if state is None:
        return RevokedStatus([], False, None, None, reason)
    text, confirmed = state
    try:
        entries = read_revoked(text, now=confirmed, expires_required=False)
    except RevokedError:
        entries = []  # unreachable for a list that was accepted once, unless the cache file was edited
    return RevokedStatus(entries, False, confirmed, version_of(text), reason)
