"""Repo format 1: read a repo's `repo.json`, check it, and keep what a server needs to follow it.

The format is the one that `texzel-ext-repo-template/README.md` defines and its `tools/build_repo.py` writes: `repo.json` (UTF 8 JSON) and `repo.json.minisig`,
a minisign signature of the exact bytes with the signed comment `texzel-repo <version> <sha256 of repo.json>`. The library reads what that tool writes, byte for byte.

`parse` is the pure part (bytes in, `RepoStatus` out, or one `RepoError` that names the problem). `fetch_and_verify` adds the download.
There is no automatic update anywhere in this module: it reads and checks, and the owner decides.

A server does this, in order (the same as `tools/build_repo.py --check`):

1. fetch `repo.json` and `repo.json.minisig`;
2. if a key is pinned, require that `key` is that key (`RepoKeyChanged` otherwise, with both fingerprints for the screen);
3. verify the signature with that key (`RepoSignatureError`), and only then read the file;
4. check `format`, the signed comment (version and SHA-256), `expires` (`RepoExpired`, `RepoTooLong`) and that `version` did not go back (`RepoWentBack`) or stay the same with other bytes (`RepoChanged`);
5. at install: `verify_entry` for the package, and `index.revoked_hit(status.revoked, id, sha256)`. A community repo's `revoked` list applies only to its own installs.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from . import index as indexlib, manifest as mf, package, pypi, scan as scanlib, signing

FORMAT = 1
MAX_DAYS = 90
MAX_REPO_BYTES = 10 * 1024 * 1024
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
NO_EXPIRY_NOTICE = "This repo does not prove its list is current."
REVOKED_FIELDS = ("id", "version", "sha256", "reason", "at")


class RepoError(ValueError):
    """A repo that a server must not use. `problems` holds every problem found, each a plain sentence. `code` names the kind."""

    code = "repo_invalid"

    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


class RepoFetchError(RepoError):
    """The address did not answer, or answered with something that is not allowed (not https, too big, too many redirects)."""

    code = "repo_unreachable"


class RepoSignatureError(RepoError):
    code = "repo_signature"


class RepoFormatError(RepoError):
    code = "repo_format"


class RepoKeyChanged(RepoError):
    """`repo.json` names another key than the pinned one, and it is signed by that other key. Updates from the repo stop until the owner accepts the new key."""

    code = "repo_key_changed"

    def __init__(self, old_key: str, new_key: str):
        self.old_key, self.new_key = old_key.strip(), new_key.strip()
        self.old_fingerprint, self.new_fingerprint = fingerprint(self.old_key), fingerprint(self.new_key)
        super().__init__(f"The repo key changed. Pinned {self.old_fingerprint}, repo.json now says {self.new_fingerprint}.")


class RepoExpired(RepoError):
    code = "repo_expired"

    def __init__(self, expires: datetime):
        self.expires = expires
        super().__init__(f"repo.json ran out on {expires:%d/%m/%Y}. A server does not use an expired list. The maintainer must publish a fresh one.")


class RepoTooLong(RepoError):
    code = "repo_too_long"


class RepoWentBack(RepoError):
    code = "repo_went_back"

    def __init__(self, cached: int, version: int):
        self.cached_version, self.version = cached, version
        super().__init__(f"The repo went back from version {cached} to {version}. It is not used.")


class RepoChanged(RepoError):
    """The same version number with other bytes."""

    code = "repo_changed"

    def __init__(self, version: int):
        self.version = version
        super().__init__(f"Version {version} of repo.json changed since it was last seen.")


# ---------------------------------------------------------------- small helpers


def utc(value: object, field_name: str) -> datetime:
    """Parse a UTC time written like 2026-12-30T00:00:00Z. A date alone, or a time with no Z or offset, is refused."""
    if not isinstance(value, str) or "T" not in value:
        raise RepoFormatError(f"`{field_name}` must be a UTC date and time like 2026-12-30T00:00:00Z.")
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise RepoFormatError(f"`{field_name}` is {value!r}. Write it like 2026-12-30T00:00:00Z.") from None
    if when.tzinfo is None:
        raise RepoFormatError(f"`{field_name}` has no time zone. Write it like 2026-12-30T00:00:00Z.")
    return when.astimezone(timezone.utc)


def stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(key_line: str) -> str:
    """The fingerprint a server shows for a repo key: SHA-256 of the 42 key bytes, in upper case groups of 8 hex characters."""
    signing.public_key_text(key_line)  # raises for a bad key
    digest = hashlib.sha256(base64.b64decode(key_line.strip())).hexdigest().upper()
    return " ".join(digest[i:i + 8] for i in range(0, 64, 8))


def fingerprint_matches(key_line: str, typed: str, length: int = 8) -> bool:
    """Did the owner type the start of the fingerprint? Spaces and case do not count. The owner types the first 8 characters (or more)."""
    clean = "".join(typed.split()).upper()
    return len(clean) >= length and fingerprint(key_line).replace(" ", "").startswith(clean)


def repo_comment(version: int, sha: str) -> str:
    """The signed (trusted) comment of repo.json.minisig. It ties the signature to one version of one file."""
    return f"texzel-repo {version} {sha}"


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def check_revoked(entries: object) -> list[dict]:
    """The `revoked` list of a repo: each entry has `id`, `version`, `sha256` (64 lower case hex characters), `reason` and `at`, all text. Raises RepoFormatError."""
    if not isinstance(entries, list):
        raise RepoFormatError("revoked must be a list.")
    out, problems = [], []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            problems.append(f"revoked[{i}] must be a mapping.")
            continue
        for k in REVOKED_FIELDS:
            if not isinstance(e.get(k), str) or not e[k].strip():
                problems.append(f"revoked[{i}]: `{k}` is required and must be text (put the version in quotes).")
        if isinstance(e.get("sha256"), str) and not (len(e["sha256"]) == 64 and all(c in "0123456789abcdef" for c in e["sha256"])):
            problems.append(f"revoked[{i}]: `sha256` must be 64 lower case hex characters.")
        for k in sorted(set(e) - set(REVOKED_FIELDS)):
            problems.append(f"revoked[{i}]: unknown field `{k}`.")
        out.append({k: e[k] for k in REVOKED_FIELDS if k in e})
    if problems:
        raise RepoFormatError(problems)
    return out


# ---------------------------------------------------------------- the result


@dataclass
class RepoStatus:
    """A repo that passed every check of `parse`. `doc` is the whole `repo.json`."""

    doc: dict
    sha256: str
    key: str
    fingerprint: str
    version: int
    generated: datetime
    expires: datetime | None
    first_use: bool
    expired: bool = False
    notices: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.doc["name"]

    @property
    def description(self) -> str:
        return self.doc["description"]

    @property
    def maintainer(self) -> dict:
        return self.doc["maintainer"]

    @property
    def homepage(self) -> str:
        return self.doc["homepage"]

    @property
    def extensions(self) -> list[dict]:
        return self.doc["extensions"]

    @property
    def revoked(self) -> list[dict]:
        return self.doc["revoked"]

    @property
    def state(self) -> str:
        """`ok`, `no_expiry` (the repo does not prove its list is current) or `expired` (only from `parse(..., allow_expired=True)`)."""
        return "expired" if self.expired else ("no_expiry" if self.expires is None else "ok")

    def cache(self) -> dict:
        """What to remember between fetches (the same record as the template's `--cache` file): the pinned key and the newest version seen."""
        return {"format": FORMAT, "key": self.key, "name": self.name, "version": self.version, "sha256": self.sha256, "expires": self.doc.get("expires")}

    def summary(self) -> dict:
        return {"name": self.name, "key": self.key, "fingerprint": self.fingerprint, "version": self.version, "expires": self.doc.get("expires"), "extensions": len(self.extensions),
                "revoked": len(self.revoked), "first_use": self.first_use, "sha256": self.sha256, "state": self.state, "notices": list(self.notices)}

    def find(self, ext_id: str, version: str | None = None) -> tuple[dict, dict] | None:
        """(file, entry) of an extension and one of its versions (the last when `version` is None), or None."""
        for d in self.extensions:
            if d.get("id") == ext_id and d.get("versions"):
                if version is None:
                    return d, d["versions"][-1]
                for v in d["versions"]:
                    if v.get("version") == version:
                        return d, v
        return None


# ---------------------------------------------------------------- parse


def parse(raw: bytes, signature_text: str, *, pinned_key: str | list[str] | None = None, cache: dict | None = None, now: datetime | None = None, allow_expired: bool = False) -> RepoStatus:
    """Check `repo.json` and its signature the way a server does. `pinned_key` is the key the owner confirmed (or the TUF key for the official repo), `cache` is the
    record of the last good fetch (`RepoStatus.cache()`), and either of them pins the key. `pinned_key` may be a list (the official repo: the keys of the TUF role
    `extensions-verified`, two while a key is rotated): the key in the file must be one of them. With no pin, the key in the file is trusted this once (`first_use`).
    Raises a `RepoError` that names the first thing wrong."""
    now = now or datetime.now(timezone.utc)
    if len(raw) > MAX_REPO_BYTES:
        raise RepoFormatError("repo.json is larger than 10 MB.")
    try:
        doc = json.loads(raw)
    except ValueError:
        raise RepoFormatError("repo.json is not valid JSON.") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("key"), str):
        raise RepoFormatError("repo.json has no `key`.")
    pins = [k.strip() for k in ([pinned_key] if isinstance(pinned_key, str) else list(pinned_key or [])) if k and k.strip()] or ([cache["key"].strip()] if (cache or {}).get("key") else [])
    new_key = doc["key"].strip()
    pinned = (new_key if new_key in pins else pins[0]) if pins else None
    try:
        comment = signing.verify_file(raw, signature_text, new_key)  # with the pinned key when it is the same key, with the key of the file at first use or when the key changed
    except signing.SignatureError as e:
        raise RepoSignatureError(f"The signature of repo.json is not valid: {e}") from e
    except Exception as e:  # a damaged signature or key can raise from the base64 or struct code
        raise RepoSignatureError(f"The signature file cannot be read ({type(e).__name__}).") from e
    if pinned and pinned != new_key:
        raise RepoKeyChanged(pinned, new_key)
    if doc.get("format") != FORMAT:
        raise RepoFormatError(f"repo.json has format {doc.get('format')!r}. This library reads format {FORMAT}.")
    problems = [f"`{k}` is missing." for k in ("name", "description", "homepage") if not isinstance(doc.get(k), str)]
    if not isinstance(doc.get("maintainer"), dict) or not doc["maintainer"].get("name"):
        problems.append("`maintainer` is missing.")
    version = doc.get("version")
    if not _is_int(version) or version < 1:
        raise RepoFormatError("`version` must be a whole number from 1.")
    sha = sha256_hex(raw)
    if comment != repo_comment(version, sha):
        problems.append("The signature is for another version of repo.json.")
    generated = utc(doc.get("generated"), "generated")
    if generated > now + timedelta(days=1):
        problems.append("`generated` is in the future.")
    notices: list[str] = []
    expires: datetime | None = None
    expired = False
    if "expires" not in doc:
        notices.append(NO_EXPIRY_NOTICE)
    else:
        expires = utc(doc["expires"], "expires")
        if expires <= generated:
            problems.append("`expires` is not after `generated`.")
        if expires - generated > timedelta(days=MAX_DAYS):
            raise RepoTooLong(f"`expires` is more than {MAX_DAYS} days after `generated`. A server refuses it. The maintainer must publish with `expires_days` of {MAX_DAYS} or less.")
        if now >= expires:
            expired = True
            if not allow_expired:
                raise RepoExpired(expires)
    if cache and _is_int(cache.get("version")):
        if version < cache["version"]:
            raise RepoWentBack(cache["version"], version)
        if version == cache["version"] and sha != cache.get("sha256"):
            raise RepoChanged(version)
    exts = doc.get("extensions")
    if not isinstance(exts, list) or not isinstance(doc.get("revoked"), list):
        problems.append("`extensions` and `revoked` must be lists.")
    else:
        try:
            check_revoked(doc["revoked"])
        except RepoFormatError as e:
            problems.extend(e.problems)
        ids: set = set()
        for d in exts:
            if not isinstance(d, dict) or not d.get("key"):
                problems.append("An extension entry has no `key`.")
                continue
            problems.extend(f"{d.get('id')}: {p.path} {p.message}" for p in indexlib.validate_file(d))
            if d.get("id") in ids:
                problems.append(f"{d.get('id')}: listed twice.")
            ids.add(d.get("id"))
    if problems:
        raise RepoFormatError(problems)
    return RepoStatus(doc=doc, sha256=sha, key=new_key, fingerprint=fingerprint(new_key), version=version, generated=generated, expires=expires,
                      first_use=pinned is None, expired=expired, notices=notices)


def verify_entry(doc: dict, entry: dict, data: bytes, signature_text: str, *, official: bool = False, texzel_public: str | list[str] | None = None) -> list[mf.Problem]:
    """The checks at install or update of one version of a listed extension (step 5 of the server list): SHA-256, the signature of the extension key, the manifest,
    the permission list and level against the entry, `index.check_version(official=...)`, and the scan (undeclared access, code that cannot be read).
    `official=False` (a community repo): the level must be `community`, and hooks, the System tier and raw tokens pass this check (the server still installs hooks off, and refuses raw tokens, for a version that is not Verified).
    `official=True`: Verified versions are signed by `texzel_public` and the rules of the official index apply. Returns the problems found (empty: fine)."""
    tag = f"{doc.get('id')} {entry.get('version')}"
    if not official and entry.get("level") != "community":
        return [mf.Problem("level_not_community", "/level", f"{tag}: `level` must be community. Only Texzel can make a version Verified, and it does not review a community repo.", "Set level to community.")]
    try:
        indexlib.verify_artifact(data, entry, doc, signature_text, texzel_public)
        man, files = package.read(data)
    except signing.SignatureError as e:
        return [mf.Problem("artifact_invalid", "", f"{tag}: {e}", "Build and sign the package again.")]
    except package.PackageError as e:
        return [mf.Problem("artifact_invalid", "", f"{tag}: {e}", "Build the package again.")]
    except Exception as e:  # a damaged signature file can raise from the base64 or struct code
        return [mf.Problem("artifact_invalid", "", f"{tag}: the signature file cannot be read ({type(e).__name__}).", "Sign the package again.")]
    out = [mf.Problem(p.code, p.path, f"{tag}: manifest {p.path} {p.message}", p.fix) for p in mf.errors_only(mf.validate(man))]
    out += indexlib.check_version(doc, entry, man, official=official)
    out += scanlib.scan(files, man, known_wheels=pypi.published(files)).problems(notes=False)
    return out


# ---------------------------------------------------------------- fetch


def locate(src: str) -> str:
    """The address or path of repo.json for a folder, a site address or a file."""
    if "://" in src:
        return src if src.endswith(".json") else src.rstrip("/") + "/repo.json"
    p = Path(src).expanduser()
    return str(p / "repo.json" if p.is_dir() else p)


def _allowed(url: str, allow_loopback_http: bool) -> bool:
    parts = urlsplit(url)
    return parts.scheme == "https" or (allow_loopback_http and parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1"))


def fetch(src: str, *, limit: int = MAX_REPO_BYTES, what: str = "file", allow_loopback_http: bool = False, allow_local: bool = False,
          transport: httpx.BaseTransport | None = None) -> bytes:
    """Read an https address. Follows at most 5 redirects, each only to https. Never reads more than `limit`. Plain `http` is allowed only for localhost and only with
    `allow_loopback_http` (tests). A local path (a folder on a stick, for a check by hand) is read only with `allow_local`: a server never passes it. Raises RepoFetchError."""
    if "://" not in src:
        if not allow_local:
            raise RepoFetchError("A repo address must start with https://.")
        try:
            data = Path(src).read_bytes()
        except OSError as e:
            raise RepoFetchError(f"Cannot read {what} {src}: {e.strerror or e}.") from e
        if len(data) > limit:
            raise RepoFetchError(f"{what} {src} is larger than {limit // (1024 * 1024) or 1} MB.")
        return data
    url = src
    try:
        with httpx.Client(transport=transport, timeout=30, follow_redirects=False, headers={"user-agent": "texzel-ext-repo"}) as client:
            for _ in range(6):
                if not _allowed(url, allow_loopback_http):
                    raise RepoFetchError(f"{what} {url} must be an https address.")
                with client.stream("GET", url) as r:
                    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                        url = urljoin(url, r.headers["location"])
                        continue
                    if r.status_code >= 400:
                        raise RepoFetchError(f"Cannot download {what} {src}: the address answers {r.status_code}.")
                    data = b""
                    for chunk in r.iter_bytes():
                        data += chunk
                        if len(data) > limit:
                            raise RepoFetchError(f"{what} {src} is larger than {limit // (1024 * 1024) or 1} MB.")
                    return data
            raise RepoFetchError(f"{what} {src} redirects too many times.")
    except httpx.HTTPError as e:
        raise RepoFetchError(f"Cannot download {what} {src}: {e}.") from e


def fetch_and_verify(url: str, pinned_key: str | list[str] | None = None, cache: dict | Path | str | None = None, *, now: datetime | None = None, allow_expired: bool = False,
                     allow_loopback_http: bool = False, allow_local: bool = False, transport: httpx.BaseTransport | None = None) -> RepoStatus:
    """Fetch `repo.json` and `repo.json.minisig` from `url` (the address of repo.json, or of the folder that holds it) and check them with `parse`.
    `cache` is a record (`RepoStatus.cache()`) or the path of a cache file in the template's format. A path is read first and written after a good fetch.
    Raises a `RepoError`; a failed fetch changes nothing."""
    where = locate(url)
    path = Path(cache).expanduser() if isinstance(cache, (str, Path)) else None
    record = cache if isinstance(cache, dict) else None
    if path is not None and path.is_file():
        try:
            record = json.loads(path.read_text())
        except ValueError:
            raise RepoFormatError(f"The cache file {path} is damaged. Delete it to trust this repo again on first use.") from None
    raw = fetch(where, limit=MAX_REPO_BYTES, what="repo.json", allow_loopback_http=allow_loopback_http, allow_local=allow_local, transport=transport)
    sig = fetch(where + ".minisig", limit=MAX_SIGNATURE_BYTES, what="repo.json.minisig", allow_loopback_http=allow_loopback_http, allow_local=allow_local,
                transport=transport).decode("utf-8", "replace")
    status = parse(raw, sig, pinned_key=pinned_key, cache=record, now=now, allow_expired=allow_expired)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(status.cache(), indent=2) + "\n")
        os.replace(tmp, path)
    return status
