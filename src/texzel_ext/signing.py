"""Signatures: minisign for packages (K9, M2, M3) and Ed25519 `v1a` for requests to remote extensions (P20).

Minisign formats are written from the minisign documentation (public key and signature files, the "ED" prehashed signature and the global
signature over the trusted comment). The secret key file uses minisign's scrypt box. Only the public key and signature files are what a server
reads, so those are the parts a package check depends on.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

TOLERANCE_S = 300


class SignatureError(ValueError):
    """The signature does not match. The message says what, in plain words."""


# ---------------------------------------------------------------- v1a, for remote extensions
def test_keypair() -> tuple[Ed25519PrivateKey, str]:
    """A private key and its public key in the `whpk_` form. For tests of a remote extension's receiver."""
    key = Ed25519PrivateKey.generate()
    return key, public_text(key)


test_keypair.__test__ = False  # not a pytest test


def public_text(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return "whpk_" + base64.b64encode(raw).decode()


def private_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def sign_v1a(key: Ed25519PrivateKey, msg_id: str, timestamp: int, body: bytes) -> str:
    """`v1a,` and the base64 Ed25519 signature of `<id>.<timestamp>.<body>`."""
    return "v1a," + base64.b64encode(key.sign(f"{msg_id}.{timestamp}.".encode() + body)).decode()


def verify_v1a(public_key: str, headers: dict, body: bytes, *, now: float | None = None) -> bool:
    """The check that remote-extensions.md shows, as a function. `headers` keys are lowercase."""
    msg_id, ts, given = headers.get("webhook-id", ""), headers.get("webhook-timestamp", ""), headers.get("webhook-signature", "")
    if not (msg_id and ts.isdigit() and given):
        return False
    if abs((now if now is not None else time.time()) - int(ts)) > TOLERANCE_S:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key.removeprefix("whpk_")))
    except ValueError:
        return False
    signed = f"{msg_id}.{ts}.".encode() + body
    for sig in given.split():
        if sig.startswith("v1a,"):
            try:
                key.verify(base64.b64decode(sig[4:]), signed)
                return True
            except (InvalidSignature, ValueError):
                continue
    return False


def signed_request(private_key: Ed25519PrivateKey, path: str, *, fixture: tuple[str, str] | None = None, payload: dict | None = None,
                   installation: str = "inst_test", timestamp: int | None = None, event: dict | None = None) -> tuple[dict, bytes]:
    """The headers and the body that Texzel sends to a remote extension at `path` (for example `/events`). `timestamp=0` makes a request that is too old."""
    from . import fixtures
    if event is None and path.endswith("/events"):
        event = fixtures.load(*fixture) if fixture else {"id": "01TEST", "type": "task.confirmed", "v": 1, "entity": "task:1", "occurred_at": "2026-11-27T09:00:00+00:00", "actor": "owner", "correlation_id": None, "payload": payload or {}}
        event = {**event, "replay": False}
    body = json.dumps(event if event is not None else (payload or {}), separators=(",", ":")).encode()
    msg_id = (event or {}).get("id") or "msg_test"
    ts = int(time.time()) if timestamp is None else timestamp
    headers = {"content-type": "application/json", "user-agent": "texzel-extensions/1", "webhook-id": msg_id, "webhook-timestamp": str(ts),
               "webhook-signature": sign_v1a(private_key, msg_id, ts, body), "texzel-installation": installation}
    return headers, body


# ---------------------------------------------------------------- minisign
def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _pick_params(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """libsodium's pickparams for scrypt: (N, r, p)."""
    opslimit = max(opslimit, 32768)
    r = 8
    if opslimit < memlimit // 32:
        p, max_n = 1, opslimit // (r * 4)
        n_log2 = 1
        while n_log2 < 63 and (1 << n_log2) <= max_n // 2:
            n_log2 += 1
    else:
        max_n = memlimit // (r * 128)
        n_log2 = 1
        while n_log2 < 63 and (1 << n_log2) <= max_n // 2:
            n_log2 += 1
        maxrp = min((opslimit // 4) // (1 << n_log2), 0x3FFFFFFF)
        p = max(maxrp // r, 1)
    return 1 << n_log2, r, p


def _stream(password: bytes, salt: bytes, opslimit: int, memlimit: int) -> bytes:
    n, r, p = _pick_params(opslimit, memlimit)
    maxmem = min(max(128 * n * r * 2, 64 * 1024 * 1024), 2**31 - 1)  # Python refuses a larger number. The default limits need a little over 1 GB
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=104)


SENSITIVE = (33554432, 1073741824)


def keygen(secret_path: Path, public_path: Path, password: str, *, force: bool = False, limits: tuple[int, int] = SENSITIVE) -> str:
    """Make a key pair. Refuses to replace a key unless `force`. Returns the key id (16 hex characters)."""
    if (secret_path.exists() or public_path.exists()) and not force:
        raise FileExistsError(f"{secret_path} exists. Use --force to replace it. A new key needs a new review.")
    key = Ed25519PrivateKey.generate()
    pk = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sk = private_bytes(key) + pk  # libsodium's secret key is the seed and the public key
    key_id = os.urandom(8)
    checksum = hashlib.blake2b(b"Ed" + key_id + sk, digest_size=32).digest()
    plain = key_id + sk + checksum
    if password:
        salt = os.urandom(32)
        enc = bytes(a ^ b for a, b in zip(plain, _stream(password.encode(), salt, *limits)))
        head = b"Ed" + b"Sc" + b"B2" + salt + struct.pack("<QQ", *limits)
    else:
        enc = plain
        head = b"Ed" + b"\0\0" + b"B2" + b"\0" * 32 + struct.pack("<QQ", 0, 0)
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    secret_path.write_text("untrusted comment: minisign encrypted secret key\n" + _b64(head + enc) + "\n")
    os.chmod(secret_path, 0o600)
    public_path.write_text(f"untrusted comment: minisign public key: {key_id[::-1].hex().upper()}\n" + _b64(b"Ed" + key_id + pk) + "\n")
    return key_id[::-1].hex().upper()


def public_key_text(public_path_or_text: str | Path) -> tuple[bytes, bytes]:
    """(key id, 32 byte public key) from a minisign public key file's text or path. A bare base64 line (`RWQ...`) works too, as in the index."""
    text = Path(public_path_or_text).read_text() if isinstance(public_path_or_text, Path) else str(public_path_or_text)
    line = [x for x in text.strip().splitlines() if not x.startswith("untrusted comment:")][-1].strip()
    raw = base64.b64decode(line)
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise SignatureError("This is not a minisign public key.")
    return raw[2:10], raw[10:]


def public_key_line(key_id: bytes, pk: bytes) -> str:
    """The base64 line of a minisign public key from its key id (8 bytes) and its raw Ed25519 key (32 bytes). The inverse of `public_key_text`."""
    return _b64(b"Ed" + key_id + pk)


def load_secret(secret_path: Path, password: str) -> tuple[bytes, Ed25519PrivateKey]:
    lines = secret_path.read_text().strip().splitlines()
    raw = base64.b64decode(lines[-1])
    if raw[:2] != b"Ed" or len(raw) != 158:
        raise SignatureError("This is not a minisign secret key.")
    kdf, salt, (ops, mem), body = raw[2:4], raw[6:38], struct.unpack("<QQ", raw[38:54]), raw[54:]
    plain = body if kdf == b"\0\0" else bytes(a ^ b for a, b in zip(body, _stream(password.encode(), salt, ops, mem)))
    key_id, sk, checksum = plain[:8], plain[8:72], plain[72:]
    if hashlib.blake2b(b"Ed" + key_id + sk, digest_size=32).digest() != checksum:
        raise SignatureError("The password is not right, or the key file is damaged.")
    return key_id, Ed25519PrivateKey.from_private_bytes(sk[:32])


def sign_file(path: Path, secret_path: Path, password: str, trusted_comment: str, out: Path | None = None) -> Path:
    """Write `<path>.minisig` next to the file: the prehashed (`ED`) signature and the signed trusted comment."""
    key_id, key = load_secret(secret_path, password)
    sig = key.sign(hashlib.blake2b(path.read_bytes(), digest_size=64).digest())
    global_sig = key.sign(sig + trusted_comment.encode())
    out = out or Path(str(path) + ".minisig")
    out.write_text(f"untrusted comment: signature from texzel ext secret key\n{_b64(b'ED' + key_id + sig)}\ntrusted comment: {trusted_comment}\n{_b64(global_sig)}\n")
    return out


def _match_key(signature_text: str, keys: list[str] | tuple[str, ...]) -> str:
    """The key of a list (two while a key is rotated) that has the key id written in the signature."""
    if not keys:
        raise SignatureError("No trusted key is known.")
    try:
        want = base64.b64decode(signature_text.strip().splitlines()[1])[2:10]
    except (IndexError, ValueError):
        return keys[0]  # verify_file gives the plain error for an unreadable signature
    for key in keys:
        if public_key_text(key)[0] == want:
            return key
    raise SignatureError("This was signed with another key than the trusted ones.")


def verify_file(data: bytes, signature_text: str, public_key: str | Path | list[str] | tuple[str, ...]) -> str:
    """Check a minisign signature of `data` against a public key, or against a list of them (the one with the key id of the signature is used).
    Returns the trusted comment. Raises SignatureError."""
    if isinstance(public_key, (list, tuple)):
        public_key = _match_key(signature_text, public_key)
    key_id, pk = public_key_text(public_key)
    lines = signature_text.strip().splitlines()
    if len(lines) < 4 or not lines[2].startswith("trusted comment: "):
        raise SignatureError("The signature file is not a minisign signature.")
    raw = base64.b64decode(lines[1])
    if len(raw) != 74 or raw[:2] not in (b"ED", b"Ed"):
        raise SignatureError("The signature file is not a minisign signature.")
    if raw[2:10] != key_id:
        raise SignatureError("This package was signed with another key than the one pinned.")
    sig = raw[10:]
    pub = Ed25519PublicKey.from_public_bytes(pk)
    message = hashlib.blake2b(data, digest_size=64).digest() if raw[:2] == b"ED" else data
    comment = lines[2][len("trusted comment: "):]
    try:
        pub.verify(sig, message)
        pub.verify(base64.b64decode(lines[3]), sig + comment.encode())
    except (InvalidSignature, ValueError) as e:
        raise SignatureError("The signature does not match this file.") from e
    return comment


def trusted_comment(ext_id: str, version: str, sha256: str) -> str:
    return f"{ext_id} {version} {sha256}"


def key_text_for_index(public_path: Path) -> str:
    """The base64 line of a public key file, as `key:` in an index file."""
    return [x for x in public_path.read_text().strip().splitlines() if not x.startswith("untrusted comment:")][-1].strip()
