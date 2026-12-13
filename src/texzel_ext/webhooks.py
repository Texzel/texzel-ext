"""Incoming webhooks that an extension owns: the manifest field `webhooks`, the check of a message, and the `Webhook` that a handler gets.

The server makes an address for each webhook of the manifest, and the owner turns it on. A message that arrives is checked by the server before it stores anything or starts
any extension. This module has what the SDK and the server share, so the two never disagree: the rules of the manifest, the check (`check`), the handshakes of Slack and
Microsoft Graph, the headers that may be passed on, the fake sender for tests (`FakeSender`), and `Webhook`.

The check is a fixed list. An author names one of its methods and the setting that holds the secret. An author never writes the check as code, and a webhook with no check is not
valid:

* `hmac_sha256`: the signature of the body in a header (`header`), made with the secret (`secret`), as hex or base64 (`encoding`), with an optional `prefix` such as `sha256=`.
  With `timestamp_header` the signed text is `<timestamp>.<body>`, and the time must be within `tolerance` seconds (30 to 900, default 300).
* `token`: the secret itself in a named header (`header`), with an optional `prefix`.
* `slack`, `github`, `stripe` and `microsoft_graph`: the public rule of each service, ready made. They need only `secret`.

Every refusal is the same to the sender. The reasons here (`Verdict.reason`) are for the tests and the owner's page only. They never go to a sender.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_WEBHOOKS = 5  # the most webhooks one extension may have
READ_LIMIT = 1_000_000  # the server reads at most 1 MB of a body, so that it can check the signature of a message that is larger than it passes on
PASS_LIMIT = 64_000  # a checked message over 64 kB is refused, never cut: a cut body no longer matches its signature, and a handler could act on half a message
DEFAULT_TOLERANCE = 300
MIN_TOLERANCE, MAX_TOLERANCE = 30, 900
MAX_TITLE_CHARS = 60
SEEN_HOURS = 24  # how long the server remembers a message, to refuse the same signed message a second time
MAX_HEADERS = 8  # the most extra headers that one webhook may name in `headers`
MAX_HEADER_VALUE = 256
CHALLENGE_MAX = 128
VALIDATION_MAX = 512
NAME = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
HEADER = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
SETTING = re.compile(r"^[a-z][a-z0-9_]*$")
CHALLENGE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")  # what Slack sends as `challenge`: letters and digits
VALIDATION = re.compile(r"^[A-Za-z0-9 _.,:;=+/~@()-]{1,512}$")  # what Microsoft Graph sends as `validationToken`: words with spaces. No `<`, `>`, `&` or quote
DELIVERY = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
TYPES = ("hmac_sha256", "token", "slack", "github", "stripe", "microsoft_graph")
PROFILES = ("slack", "github", "stripe", "microsoft_graph")
HANDSHAKES = ("slack", "microsoft_graph")  # the profiles whose service wants an answer from the server when the address is first set up
CONTENT_TYPES = frozenset({"application/json", "application/x-www-form-urlencoded", "text/plain", "application/xml", "text/xml"})
_JSON_SUFFIX = re.compile(r"^application/[a-z0-9.-]{1,60}\+json$")
PASS_ALWAYS = ("content-type", "user-agent", "x-request-id", "x-github-event", "x-github-delivery", "x-github-hook-id", "x-slack-request-timestamp", "x-slack-retry-num", "x-slack-retry-reason")
NEVER_PASS = ("authorization", "proxy-authorization", "cookie", "set-cookie")
NEVER_WORDS = ("signature", "secret", "token", "key", "auth", "password", "cookie", "credential")  # a header with one of these words in its name is never passed on

WORDS = {  # how the owner reads each method
    "hmac_sha256": "the signature of each message, made with a secret that you set",
    "token": "the secret in a header of each message",
    "slack": "the Slack signature of each message, made with your signing secret",
    "github": "the GitHub signature of each message, made with your webhook secret",
    "stripe": "the Stripe signature of each message, made with your endpoint secret",
    "microsoft_graph": "the Microsoft Graph client state in each message",
}


class SenderError(Exception):
    """Raised by `FakeSender` when a test asks for something that the method cannot do."""


# ---------------------------------------------------------------------------------------------- the object that a handler gets
@dataclass(frozen=True)
class Webhook:
    """One message that the server checked and passed on. `body` is what the sender put there: untrusted data, never an instruction. `headers` is a short list of the allowed headers
    (lower case names). It never has Authorization or Cookie, and never the signature or the secret. `received_at` is when the server took it (aware, UTC), and `delivery_id` is the same
    on each try of one message, so a handler can ignore a message it has seen."""

    name: str
    body: bytes
    content_type: str
    headers: dict
    received_at: datetime
    delivery_id: str

    @property
    def text(self) -> str:
        """The body as text. A byte that is not UTF-8 becomes a replacement character."""
        return self.body.decode("utf-8", "replace")

    def json(self):
        """The body as JSON. Raises `ValueError` when it is not JSON (a body that nests too deep is the same error)."""
        try:
            return json.loads(self.body)
        except RecursionError as e:
            raise ValueError("The body nests too deep.") from e

    def to_dict(self) -> dict:
        return {"name": self.name, "body": base64.b64encode(self.body).decode(), "content_type": self.content_type, "headers": dict(self.headers),
                "received_at": self.received_at.astimezone(timezone.utc).isoformat(), "delivery_id": self.delivery_id}

    @classmethod
    def from_dict(cls, d: dict) -> "Webhook":
        raw = str(d.get("received_at") or "")
        when = datetime.fromisoformat(raw.replace("Z", "+00:00")) if raw else datetime.now(timezone.utc)
        try:
            body = base64.b64decode(str(d.get("body") or ""), validate=True)
        except (binascii.Error, ValueError):
            body = b""
        headers = {str(k): str(v) for k, v in (d.get("headers") or {}).items()} if isinstance(d.get("headers"), dict) else {}
        return cls(str(d.get("name", "")), body, str(d.get("content_type", "")), headers, when if when.tzinfo else when.replace(tzinfo=timezone.utc), str(d.get("delivery_id", "")))


# ---------------------------------------------------------------------------------------------- the manifest
def _items(manifest: dict) -> dict:
    wh = manifest.get("webhooks")
    return {k: v for k, v in wh.items() if isinstance(v, dict)} if isinstance(wh, dict) else {}


def forbidden_header(name: str) -> bool:
    low = name.lower()
    return low in NEVER_PASS or any(w in low for w in NEVER_WORDS)


def problems(manifest: dict) -> list[tuple[str, str, str, str]]:
    """The problems of `webhooks` in a manifest, as (code, path, message, fix). The codes: `webhook_count`, `webhook_title`, `webhook_verify`, `webhook_field`, `webhook_secret`,
    `webhook_header`, `webhook_tolerance`."""
    wh = manifest.get("webhooks")
    if not isinstance(wh, dict):
        return []  # the schema says what is wrong
    out: list[tuple[str, str, str, str]] = []
    if len(wh) > MAX_WEBHOOKS:
        out.append(("webhook_count", "/webhooks", f"The extension has {len(wh)} webhooks. The most is {MAX_WEBHOOKS}.", f"Remove {len(wh) - MAX_WEBHOOKS} webhook(s), or take more kinds of message at one webhook."))
    settings = manifest.get("settings") if isinstance(manifest.get("settings"), dict) else {}
    for name, spec in sorted(wh.items()):
        if not isinstance(spec, dict):
            continue
        path = f"/webhooks/{name}"
        title = spec.get("title")
        if isinstance(title, str) and (not title.strip() or len(title) > MAX_TITLE_CHARS):
            out.append(("webhook_title", f"{path}/title", f"The title of the webhook {name} must have 1 to {MAX_TITLE_CHARS} characters.", "Write a short title the owner will understand."))
        v = spec.get("verify")
        if not isinstance(v, dict) or v.get("type") not in TYPES:
            out.append(("webhook_verify", f"{path}/verify", f"The webhook {name} has no check. A webhook must name one of: {', '.join(TYPES)}.",
                        "Add verify with a type and a secret. The address itself is secret, but that is not a check."))
            continue
        kind = v["type"]
        allowed = {"hmac_sha256": {"type", "secret", "header", "prefix", "encoding", "timestamp_header", "tolerance"}, "token": {"type", "secret", "header", "prefix"},
                   "stripe": {"type", "secret", "tolerance"}}.get(kind, {"type", "secret"})
        for extra in sorted(set(v) - allowed):
            out.append(("webhook_field", f"{path}/verify/{extra}", f"The check {kind} of the webhook {name} has no field {extra}.", f"Remove {extra}. {'The ready made checks need only a secret.' if kind in PROFILES else ''}".strip()))
        if kind in ("hmac_sha256", "token") and not v.get("header"):
            out.append(("webhook_field", f"{path}/verify/header", f"The check {kind} of the webhook {name} needs header: the name of the header that holds the {'signature' if kind == 'hmac_sha256' else 'secret'}.", "Add header."))
        if v.get("tolerance") is not None and (not isinstance(v["tolerance"], int) or isinstance(v["tolerance"], bool) or not MIN_TOLERANCE <= v["tolerance"] <= MAX_TOLERANCE):
            out.append(("webhook_tolerance", f"{path}/verify/tolerance", f"The tolerance of the webhook {name} must be a whole number of seconds from {MIN_TOLERANCE} to {MAX_TOLERANCE}.", "Use 300, or leave it out."))
        if kind == "hmac_sha256" and v.get("tolerance") is not None and not v.get("timestamp_header"):
            out.append(("webhook_field", f"{path}/verify/tolerance", f"The webhook {name} has a tolerance and no timestamp_header. There is no time to compare.", "Add timestamp_header, or remove tolerance."))
        secret = v.get("secret")
        if not isinstance(secret, str) or not SETTING.match(secret):
            out.append(("webhook_secret", f"{path}/verify/secret", f"The webhook {name} must name the setting that holds its secret.", "Add a setting with type: string and secret: true, and name it in verify.secret."))
        else:
            s = settings.get(secret)
            if not isinstance(s, dict) or s.get("type") != "string" or not s.get("secret"):
                out.append(("webhook_secret", f"{path}/verify/secret", f"The webhook {name} names the setting {secret}, which must have type: string and secret: true, so that it is sealed.",
                            f"Add a setting named {secret} with type: string and secret: true."))
        for key in ("header", "timestamp_header"):
            if isinstance(v.get(key), str) and not HEADER.match(v[key]):
                out.append(("webhook_header", f"{path}/verify/{key}", f"{v[key]!r} is not a header name. Use letters, digits and dashes.", "Write the name of the header, for example X-Signature."))
        if isinstance(spec.get("delivery_id_header"), str) and not HEADER.match(spec["delivery_id_header"]):
            out.append(("webhook_header", f"{path}/delivery_id_header", f"{spec['delivery_id_header']!r} is not a header name. Use letters, digits and dashes.", "Write the name of the header, for example X-Delivery-Id."))
        if kind in PROFILES and spec.get("delivery_id_header"):
            out.append(("webhook_field", f"{path}/delivery_id_header", f"The ready made check {kind} has its own delivery id. Remove delivery_id_header.", "Remove delivery_id_header."))
        hs = spec.get("headers")
        if isinstance(hs, list):
            if len(hs) > MAX_HEADERS:
                out.append(("webhook_header", f"{path}/headers", f"The webhook {name} names {len(hs)} headers. The most is {MAX_HEADERS}.", "Name only the headers that the handler reads."))
            for h in hs:
                if not isinstance(h, str) or not HEADER.match(h):
                    out.append(("webhook_header", f"{path}/headers", f"{h!r} is not a header name.", "Use letters, digits and dashes."))
                elif forbidden_header(h) or h.lower() == str(v.get("header", "")).lower():
                    out.append(("webhook_header", f"{path}/headers", f"The header {h} is never passed on. A header that holds a signature, a secret, a token, a key or a sign in is for the server to check.",
                                "Remove it. The server has already checked the message."))
    return out


def warnings(manifest: dict) -> list[tuple[str, str, str, str]]:
    """Things that are valid and weak, as (code, path, message, fix): a check that has no protection against a message that is sent a second time."""
    out: list[tuple[str, str, str, str]] = []
    for name, spec in sorted(_items(manifest).items()):
        v = spec.get("verify") if isinstance(spec.get("verify"), dict) else {}
        if v.get("type") == "token" and not spec.get("delivery_id_header"):
            out.append(("webhook_replay", f"/webhooks/{name}", f"The webhook {name} checks a token, and a token is the same in each message. A message that someone copies can be sent again.",
                        "Add delivery_id_header if the sender gives each message an id. The server then ignores an id it has seen."))
        if v.get("type") == "hmac_sha256" and not v.get("timestamp_header") and not spec.get("delivery_id_header"):
            out.append(("webhook_replay", f"/webhooks/{name}", f"The webhook {name} has no timestamp and no delivery id. The server ignores a signed message that it has seen in the last {SEEN_HOURS} hours, and accepts the same one after that.",
                        "Add timestamp_header or delivery_id_header if the sender has one."))
    return out


def describe(spec: dict) -> str:
    """The check in words, for the permission line."""
    v = spec.get("verify") if isinstance(spec.get("verify"), dict) else {}
    return WORDS.get(str(v.get("type")), "a check that Texzel does")


def verify_types(manifest: dict) -> dict:
    """`{name: type}` of each webhook. It is part of the permission list, so an update that adds a webhook, or changes how one is checked, asks the owner again."""
    return {n: str((s.get("verify") or {}).get("type", "")) for n, s in _items(manifest).items()}


# ---------------------------------------------------------------------------------------------- the check
@dataclass(frozen=True)
class Verdict:
    """The result of `check`. `ok` is true for a message to store and pass on, and for a handshake. `reply` is the text of a handshake (the server answers with it, and stores nothing).
    `signed` is true when the sender proved that it holds the secret (the server counts a message that is too big only then). `keys` are what the server remembers to refuse the same
    message again, `delivery_id` is the id that the handler gets, and `reason` is for the tests and the owner's page, never for a sender."""

    ok: bool
    reason: str = ""
    reply: str | None = None
    signed: bool = False
    keys: tuple = ()
    delivery_id: str = ""
    content_type: str = ""


def media_type(value: str | None) -> str:
    """The type of a Content-Type header, without its parameters, or an empty text when it is not one that a webhook takes."""
    main = (value or "").split(";", 1)[0].strip().lower()
    return main if main in CONTENT_TYPES or _JSON_SUFFIX.match(main) else ""


def _digest(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8", "replace")).digest()


def same(a: str, b: str) -> bool:
    """Do two secrets match? A compare that takes the same time for any input: it compares the SHA-256 of each, so the length does not show."""
    return hmac.compare_digest(_digest(a), _digest(b))


def _key(*parts: bytes | str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else p.encode("utf-8", "replace"))
        h.update(b"\0")
    return h.hexdigest()


def _unhex(text: str) -> bytes | None:
    return bytes.fromhex(text) if re.fullmatch(r"[0-9a-fA-F]{64}", text) else None


def _unb64(text: str) -> bytes | None:
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


def _seconds(raw: str | None, now: float, tolerance: int) -> int | None:
    """The time of a header in whole seconds, when it is a number and within `tolerance` of `now`. Milliseconds are taken too."""
    if not raw or not re.fullmatch(r"[0-9]{9,13}", raw.strip()):
        return None
    t = int(raw.strip())
    if t > 10**11:
        t //= 1000
    return t if abs(now - t) <= tolerance else None


def _mac(secret: str, signed: bytes) -> bytes:
    return hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).digest()


def _delivery(spec: dict, headers: dict, fallback: str) -> tuple[str, tuple]:
    raw = headers.get(str(spec.get("delivery_id_header", "")).lower()) if spec.get("delivery_id_header") else None
    if raw and DELIVERY.match(raw.strip()):
        return raw.strip(), (f"id:{raw.strip()}",)
    return fallback[:32], ()


def _verify_hmac(v: dict, secret: str, headers: dict, body: bytes, now: float) -> tuple[str, str, str]:
    """(the reason it failed, or an empty text; the computed MAC as hex, so the text that the sender wrote does not matter; the signed time or empty). The time is checked here too."""
    raw = headers.get(str(v.get("header", "")).lower(), "")
    prefix = str(v.get("prefix") or "")
    if not raw or len(raw) > 1024 or (prefix and not raw.startswith(prefix)):
        return "signature", "", ""
    sig_text = raw[len(prefix):].strip()
    got = _unb64(sig_text) if v.get("encoding") == "base64" else _unhex(sig_text)
    signed = body
    stamp = ""
    if v.get("timestamp_header"):
        stamp = (headers.get(str(v["timestamp_header"]).lower()) or "").strip()
        if _seconds(stamp, now, int(v.get("tolerance") or DEFAULT_TOLERANCE)) is None:
            return "timestamp", "", ""
        signed = f"{stamp}.".encode() + body
    want = _mac(secret, signed)
    return ("" if got is not None and hmac.compare_digest(want, got) else "signature"), want.hex(), stamp


def _graph_ok(secret: str, body: bytes) -> bool:
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return False
    items = data.get("value") if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        return False
    states = [same(str(i.get("clientState")), secret) if isinstance(i, dict) and isinstance(i.get("clientState"), str) else False for i in items]
    return all(states)


def check(spec: dict, secret: str, *, method: str, headers: dict, body: bytes, query: dict | None = None, now: float) -> Verdict:
    """The server's check of one request, before anything is stored and before any extension starts: the method, the content type, the size, the signature or the token compared in
    constant time, the time, and the handshakes. `headers` has lower case names. `query` is the address's query as a dict of text. `now` is the time in seconds.

    The order is cheap first. A request that fails is refused with the same answer whatever the reason, and the reason stays here."""
    if method.upper() != "POST":
        return Verdict(False, "method")
    v = spec.get("verify") if isinstance(spec.get("verify"), dict) else {}
    kind = v.get("type")
    if not secret or kind not in TYPES:
        return Verdict(False, "no_secret")
    q = query or {}
    if kind == "microsoft_graph" and "validationToken" in q:  # Graph does not sign this request, and sends no body: the only proof is that the address is right
        token = q["validationToken"]
        if body or not isinstance(token, str) or not VALIDATION.match(token):
            return Verdict(False, "handshake")
        return Verdict(True, reply=token)
    ctype = media_type(headers.get("content-type"))
    if not ctype:
        return Verdict(False, "content_type")
    if len(body) > READ_LIMIT:
        return Verdict(False, "too_big")
    keys: tuple = ()
    delivery = ""
    if kind == "hmac_sha256":
        why, sig, stamp = _verify_hmac(v, secret, headers, body, now)
        if why:
            return Verdict(False, why)
        delivery, extra = _delivery(spec, headers, _key(sig))
        keys = (_key("sig", sig, stamp), *extra)
    elif kind == "token":
        raw = headers.get(str(v.get("header", "")).lower(), "")
        prefix = str(v.get("prefix") or "")
        if len(raw) > 1024 or (prefix and not raw.startswith(prefix)) or not same(raw[len(prefix):].strip(), secret):
            return Verdict(False, "signature")
        delivery, keys = _delivery(spec, headers, _key("token", body))
    elif kind == "slack":
        stamp = (headers.get("x-slack-request-timestamp") or "").strip()
        raw = headers.get("x-slack-signature", "")
        if _seconds(stamp, now, DEFAULT_TOLERANCE) is None:
            return Verdict(False, "timestamp")
        got = _unhex(raw[3:]) if raw.startswith("v0=") else None
        want = _mac(secret, f"v0:{stamp}:".encode() + body)
        if got is None or not hmac.compare_digest(want, got):
            return Verdict(False, "signature")
        delivery, keys = _key("slack", want.hex())[:32], (_key("sig", want.hex(), stamp),)
    elif kind == "github":
        raw = headers.get("x-hub-signature-256", "")
        got = _unhex(raw[7:]) if raw.startswith("sha256=") else None
        want = _mac(secret, body)
        if got is None or not hmac.compare_digest(want, got):
            return Verdict(False, "signature")
        gid = (headers.get("x-github-delivery") or "").strip()
        delivery = gid if re.fullmatch(r"[A-Za-z0-9-]{1,64}", gid) else _key("github", want.hex())[:32]
        keys = (_key("sig", want.hex()), *((f"id:{gid}",) if gid == delivery else ()))
    elif kind == "stripe":
        parts = [p.strip().split("=", 1) for p in (headers.get("stripe-signature") or "").split(",") if "=" in p]
        stamps = [x[1] for x in parts if x[0] == "t"]
        sigs = [x[1] for x in parts if x[0] == "v1"]
        if len(stamps) != 1 or not sigs or len(sigs) > 5:
            return Verdict(False, "signature")
        if _seconds(stamps[0], now, int(v.get("tolerance") or DEFAULT_TOLERANCE)) is None:
            return Verdict(False, "timestamp")
        want = _mac(secret, f"{stamps[0]}.".encode() + body)
        hits = [hmac.compare_digest(want, g) for g in (_unhex(s) for s in sigs) if g is not None]  # no early exit: every signature is compared
        if not any(hits):
            return Verdict(False, "signature")
        delivery, keys = _key("stripe", stamps[0], body)[:32], (_key("sig", stamps[0], want.hex()),)
    else:  # microsoft_graph
        if not _graph_ok(secret, body):
            return Verdict(False, "signature")
        delivery, keys = _key("graph", body)[:32], ()  # the secret inside the body is the proof, so a replay check adds nothing, and two real notifications can be the same
    if len(body) > PASS_LIMIT:
        return Verdict(False, "too_big", signed=True)
    if kind == "slack" and ctype == "application/json" and b"url_verification" in body:
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
        if isinstance(data, dict) and data.get("type") == "url_verification":
            ch = data.get("challenge")
            if isinstance(ch, str) and CHALLENGE.match(ch):
                return Verdict(True, reply=ch, signed=True, content_type=ctype)
            return Verdict(False, "handshake", signed=True)
    return Verdict(True, signed=True, keys=keys, delivery_id=delivery, content_type=ctype)


def pass_headers(spec: dict, headers: dict) -> dict:
    """The short list of headers that a handler gets: the fixed list, the ones that the manifest names in `headers`, and the delivery id and time headers. Never Authorization or Cookie, never
    a header with a signature, secret, token, key or sign in in its name, and never the header of the check. Values are cut to 256 characters and have no control characters."""
    v = spec.get("verify") if isinstance(spec.get("verify"), dict) else {}
    want = {h.lower() for h in PASS_ALWAYS}
    want |= {str(h).lower() for h in spec.get("headers") or [] if isinstance(h, str)}
    if isinstance(spec.get("delivery_id_header"), str):
        want.add(spec["delivery_id_header"].lower())
    if isinstance(v.get("timestamp_header"), str):
        want.add(v["timestamp_header"].lower())
    never = {str(v.get("header", "")).lower()} - {""}
    out = {}
    for name in sorted(want):
        value = headers.get(name)
        if value is None or name in never or forbidden_header(name):
            continue
        out[name] = re.sub(r"[\x00-\x1f\x7f]", "", str(value))[:MAX_HEADER_VALUE]
    return out


# ---------------------------------------------------------------------------------------------- the fake sender
@dataclass
class Signed:
    """A request that a fake sender made: the `headers` (as the sender would send them), the `query` and the `body`."""

    headers: dict
    body: bytes
    query: dict = field(default_factory=dict)
    method: str = "POST"


class FakeSender:
    """A sender for tests. `FakeSender(spec, secret)` signs a message the way the service of `verify.type` does, so a test can send a message that the server accepts, a message with a wrong
    signature, or an old one. No real service is called, and the secret is the one the test chose."""

    def __init__(self, spec: dict, secret: str, now: float | None = None):
        v = spec.get("verify") if isinstance(spec.get("verify"), dict) else {}
        if v.get("type") not in TYPES:
            raise SenderError("The webhook has no check that a fake sender knows.")
        self.spec, self.secret, self.kind, self.verify, self.now = spec, secret, v["type"], v, now  # `now` is a fixed clock for a test

    @staticmethod
    def _body(body) -> tuple[bytes, str]:
        if isinstance(body, (dict, list)):
            return json.dumps(body, separators=(",", ":")).encode(), "application/json"
        if isinstance(body, str):
            return body.encode(), "application/json" if body.lstrip()[:1] in "{[" else "text/plain"
        return bytes(body), "application/json"

    def sign(self, body=b"{}", *, at: float | int | None = None, delivery_id: str | None = None, content_type: str | None = None, wrong: bool = False) -> Signed:
        """A message with a right signature, made at time `at` (seconds, default now). `wrong=True` makes the signature wrong in one byte."""
        import time
        raw, ctype = self._body(body)
        ts = int(time.time() if at is None and self.now is None else (self.now if at is None else at))
        h: dict = {"content-type": content_type or ctype}
        v, secret = self.verify, self.secret
        if self.kind == "microsoft_graph":
            data = json.loads(raw) if raw else {}
            if not isinstance(data, dict) or "value" not in data:
                data = {"value": [dict(data) if isinstance(data, dict) else {}]}
            for item in data["value"]:
                item.setdefault("clientState", secret if not wrong else secret + "x")
            raw = json.dumps(data, separators=(",", ":")).encode()
            return Signed(h, raw)
        if self.kind == "token":
            h[str(v["header"]).lower()] = f"{v.get('prefix') or ''}{secret + 'x' if wrong else secret}"
        elif self.kind == "hmac_sha256":
            signed = raw
            if v.get("timestamp_header"):
                h[str(v["timestamp_header"]).lower()] = str(ts)
                signed = f"{ts}.".encode() + raw
            mac = _mac(secret, signed)
            if wrong:
                mac = bytes([mac[0] ^ 1]) + mac[1:]
            h[str(v["header"]).lower()] = (v.get("prefix") or "") + (base64.b64encode(mac).decode() if v.get("encoding") == "base64" else mac.hex())
        elif self.kind == "slack":
            mac = _mac(secret, f"v0:{ts}:".encode() + raw)
            if wrong:
                mac = bytes([mac[0] ^ 1]) + mac[1:]
            h["x-slack-request-timestamp"], h["x-slack-signature"] = str(ts), "v0=" + mac.hex()
        elif self.kind == "github":
            mac = _mac(secret, raw)
            if wrong:
                mac = bytes([mac[0] ^ 1]) + mac[1:]
            h["x-hub-signature-256"] = "sha256=" + mac.hex()
            h["x-github-delivery"] = delivery_id or _key("fake", raw, str(ts))[:36]
            h["x-github-event"] = "push"
            h["user-agent"] = "GitHub-Hookshot/fake"
        elif self.kind == "stripe":
            mac = _mac(secret, f"{ts}.".encode() + raw)
            if wrong:
                mac = bytes([mac[0] ^ 1]) + mac[1:]
            h["stripe-signature"] = f"t={ts},v1={mac.hex()}"
        if delivery_id and spec_header(self.spec):
            h[spec_header(self.spec)] = delivery_id
        return Signed(h, raw)

    def challenge(self, value: str = "3eZbrw1aBm2rZgRNFdxV2595E9CY3gmdALWMmHkvFXO7tYXAYM8P") -> Signed:
        """The handshake of Slack: a signed message `{"type": "url_verification", "challenge": ...}`. Only the `slack` check has it."""
        if self.kind != "slack":
            raise SenderError("Only the slack check has a challenge.")
        return self.sign({"token": "fake", "challenge": value, "type": "url_verification"})

    def validation(self, token: str = "Validation: Testing client application reachability for subscription Request-Id: 8f3a1c2e-0000-4000-8000-000000000001") -> Signed:
        """The handshake of Microsoft Graph: a POST with `?validationToken=` and no body. Only the `microsoft_graph` check has it."""
        if self.kind != "microsoft_graph":
            raise SenderError("Only the microsoft_graph check has a validation token.")
        return Signed({"content-type": "text/plain"}, b"", {"validationToken": token})


def spec_header(spec: dict) -> str:
    return str(spec.get("delivery_id_header") or "").lower()
