"""`ctx.transfer`: the server streams the audio of a recording to a server that the owner approved for this extension (the `audio:read` data scope plus the host).

```python
@ext.on("recording.processed")
def on_processed(ctx, event):
    done = ctx.transfer(event.recording_id, {"method": "PUT", "url": "https://dav.example.com/backup/" + event.recording_id + ".ogg",
                                              "headers": {"Content-Type": "audio/ogg"}})
    if not done.ok:
        raise TryAgain(done.reason or "The upload did not finish.")
```

The bytes never enter the extension. The extension sends a request as data: the method (`PUT` or `POST`), the address, a few headers, the form of the body (the audio as it is, or one part
of a multipart form), and optionally a range of bytes. The server sends it through the same rules as `ctx.http`: only a host that the owner approved, https (or plain http to a host
on the owner's own network), no redirect, no header that the proxy forbids, and the sign in of the extension added by the server. The result has the status of the answer, a short
part of it, and the bytes sent. A transfer can run longer than one call of the extension, so `ctx.transfer(...)` waits for a short time and then gives the state; read it again with
`ctx.transfer.status(id)`. The limits below are the same on the server and in the test harness.
"""

from __future__ import annotations

import ipaddress
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .errors import Refused, TransferBadRequest, TransferBusy, TransferLimitReached, TransferNotAllowed, TryAgain

__all__ = ["AudioInfo", "Transfer", "TransferRequest", "Transfers", "check_request", "check_url"]

ROUTE = "/api/v1/ext-transfer"
SCOPE = "audio:read"
METHODS = ("PUT", "POST")
MAX_URL = 2048
MAX_HEADERS = 16
MAX_HEADER_VALUE = 1024
MAX_FIELDS = 16
MAX_FIELD_VALUE = 1024
MAX_FILENAME = 120
ANSWER_CHARS = 2048  # the part of the answer that the result holds
ANSWER_HEADERS = ("etag", "location", "last-modified", "content-type")  # the only answer headers that come back (an upload to S3 in parts needs the ETag of each part)
ANSWER_HEADER_CHARS = 512
STATES = ("running", "done", "failed", "cancelled")
PER_EXTENSION = 2  # transfers that run at once for one extension
PER_SERVER = 4  # and for the whole server
TIME_LIMIT_S = 4 * 3600  # one transfer ends after this, whatever it does
STALL_S = 120  # no byte moved for this long: it ends
ANSWER_S = 60  # the time that the service has to answer after the last byte
DEFAULT_BYTES_PER_DAY = 5 * 1024 ** 3
MAX_JSON_INT = 2 ** 53 - 1  # the largest whole number that JSON holds exactly. The owner may set the bytes of a day to any whole number from 0 up to it. 0 means no limit. Only the owner sets it: an extension cannot
_KEY = re.compile(r"^[A-Za-z0-9_.:-]{8,64}$")
STOP_S = 3  # a transfer stops within this many seconds when the owner turns the extension off, pauses it or removes it

# Headers that an extension may not set. The server (or the proxy) sets them, or they change how the message is framed or where it goes.
FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "trailers", "upgrade", "expect", "proxy-authorization",
                               "proxy-authenticate", "proxy-connection", "texzel-upstream", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip",
                               "content-range", "http2-settings"})
_TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_FIELD = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,64}$")
_TYPE = re.compile(r"^[a-z][a-z0-9.+-]{0,40}/[a-z0-9][a-z0-9.+-]{0,60}$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_ALLOWED_KEYS = {"method", "url", "headers", "body", "range"}


def _bad(text: str) -> TransferBadRequest:
    return TransferBadRequest(text)


def _ascii_text(value: Any, what: str, limit: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise _bad(f"{what} must be text.")
    if (not value and not allow_empty) or len(value) > limit:
        raise _bad(f"{what} must have 1 to {limit} characters.")
    if any(ord(c) < 32 or ord(c) > 126 for c in value):
        raise _bad(f"{what} may hold only printable ASCII characters, with no line break.")
    return value


def check_url(url: Any) -> tuple[str, str, int | None, str]:
    """The address of a request, read strictly. Returns `(scheme, host, port, rest)` where `rest` is the path and the query, and raises `TransferBadRequest` in plain words.

    Refused: anything that is not plain ASCII (write a name with letters of another script in its `xn--` form), a space, a backslash, a control character, user info (`user@host`),
    a scheme other than http and https, a host that is not a name or an IP address, an empty label, and a port that is not a number from 1 to 65535. A look alike host is another
    host: it is compared as text with the hosts that the owner approved, so it never matches."""
    text = _ascii_text(url, "The address", MAX_URL)
    if any(c in text for c in " \\\"<>^`{}|"):
        raise _bad("The address has a character that is not allowed in a web address (a space, a backslash, a quote or a bracket).")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as e:
        raise _bad("The address is not a valid web address.") from e
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise _bad("The address must start with https:// or http://.")
    if "@" in parts.netloc:
        raise _bad("The address may not hold a user name or a password. Put a sign in in a header, or in the settings of the extension.")
    host = (parts.hostname or "").lower()
    if not host:
        raise _bad("The address has no host.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        if host.endswith(".") or not all(_LABEL.match(x) for x in labels) or len(host) > 253:
            raise _bad("The host is not a valid name. Write it in lower case letters, digits and dashes, with no dot at the end.") from None
        if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):  # `127.1`, `0x7f.1` and `2130706433` are addresses in an old spelling, which some systems read: never accept them
            raise _bad("An IP address must be written in full, like 10.0.5.20, or as a name.") from None
    if port is not None and not 1 <= port <= 65535:
        raise _bad("The port must be from 1 to 65535.")
    rest = parts.path or "/"
    if parts.query:
        rest += "?" + parts.query
    return scheme, host, port, rest


def _headers(value: Any, multipart: bool) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > MAX_HEADERS:
        raise _bad(f"The headers must be an object with at most {MAX_HEADERS} entries.")
    out: dict[str, str] = {}
    seen: set[str] = set()
    for name, val in value.items():
        if not isinstance(name, str) or not _TOKEN.match(name):
            raise _bad("A header name may hold only letters, digits and these marks: ! # $ % & ' * + . ^ _ ` | ~ -")
        low = name.lower()
        if low in seen:
            raise _bad(f"The header {low} is there twice.")
        seen.add(low)
        if low in FORBIDDEN_HEADERS or low.startswith(("proxy-", "sec-")):
            raise _bad(f"The header {name} is set by Texzel, or changes where the message goes. It may not be set.")
        if multipart and low == "content-type":
            raise _bad("For a multipart body, Texzel sets Content-Type. Name the type of the audio part in body.content_type.")
        out[name] = _ascii_text(val, f"The value of the header {name}", MAX_HEADER_VALUE)
    return out


def _body(value: Any) -> dict:
    if value is None or value == "raw" or value == {"kind": "raw"}:
        return {"kind": "raw"}
    if not isinstance(value, dict) or value.get("kind") not in ("raw", "multipart"):
        raise _bad('The body must be "raw" or an object with kind "multipart".')
    if value["kind"] == "raw":
        if set(value) - {"kind"}:
            raise _bad("A raw body has no other field.")
        return {"kind": "raw"}
    extra = set(value) - {"kind", "field", "filename", "content_type", "fields"}
    if extra:
        raise _bad("A multipart body may have only field, filename, content_type and fields.")
    field_name = value.get("field", "file")
    if not isinstance(field_name, str) or not _FIELD.match(field_name):
        raise _bad("body.field must be a short name made of letters, digits and . _ [ ] -")
    filename = _ascii_text(value.get("filename", "audio.ogg"), "body.filename", MAX_FILENAME)
    if any(c in filename for c in '/\\"') or filename.startswith("."):
        raise _bad("body.filename may not hold a slash, a backslash or a quote, and may not start with a dot.")
    ctype = value.get("content_type", "audio/ogg")
    if not isinstance(ctype, str) or not _TYPE.match(ctype):
        raise _bad("body.content_type must look like audio/ogg.")
    fields = value.get("fields", {})
    if not isinstance(fields, dict) or len(fields) > MAX_FIELDS:
        raise _bad(f"body.fields must be an object with at most {MAX_FIELDS} entries.")
    clean: dict[str, str] = {}
    for k, v in fields.items():
        if not isinstance(k, str) or not _FIELD.match(k) or k == field_name:
            raise _bad("A form field name must be a short name made of letters, digits and . _ [ ] -, and not the name of the audio part.")
        clean[k] = _ascii_text(v, f"The form field {k}", MAX_FIELD_VALUE, allow_empty=True)
    return {"kind": "multipart", "field": field_name, "filename": filename, "content_type": ctype, "fields": clean}


def _int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 1 << 50:
        raise _bad(f"{what} must be a whole number of bytes, 0 or more.")
    return value


def check_request(request: Any) -> dict:
    """Check the request that an extension sends and return it in its clean form: `method`, `url`, `host`, `scheme`, `port`, `headers`, `body` and `range` (`{"start", "end"}` or None).
    Everything in it is data from an extension: nothing is run and nothing is trusted. Raises `TransferBadRequest` with plain words."""
    if isinstance(request, TransferRequest):
        request = request.to_dict()
    if not isinstance(request, dict) or set(request) - _ALLOWED_KEYS:
        raise _bad("The request may have only method, url, headers, body and range.")
    method = request.get("method")
    if not isinstance(method, str) or method.strip().upper() not in METHODS:
        raise _bad("The method must be PUT or POST.")
    scheme, host, port, rest = check_url(request.get("url"))
    body = _body(request.get("body"))
    rng = request.get("range")
    window = None
    if rng is not None:
        if not isinstance(rng, dict) or set(rng) - {"start", "end"}:
            raise _bad("The range may have only start and end.")
        start = _int(rng.get("start", 0), "range.start")
        end = None if rng.get("end") is None else _int(rng["end"], "range.end")
        if end is not None and end <= start:
            raise _bad("range.end must be more than range.start.")
        window = {"start": start, "end": end}
    netloc = host if ":" not in host else f"[{host}]"
    url = f"{scheme}://{netloc}{'' if port is None else f':{port}'}{rest}"
    return {"method": method.strip().upper(), "url": url, "scheme": scheme, "host": host, "port": port, "headers": _headers(request.get("headers"), body["kind"] == "multipart"),
            "body": body, "range": window}


@dataclass(frozen=True)
class TransferRequest:
    """The request as a value. A plain dict with the same keys works too."""

    method: str
    url: str
    headers: dict[str, str] | None = None
    multipart: dict | None = None  # {"field": "file", "filename": "a.ogg", "content_type": "audio/ogg", "fields": {...}}: the audio goes in this one part of a form
    start: int | None = None
    end: int | None = None

    def to_dict(self) -> dict:
        out: dict[str, Any] = {"method": self.method, "url": self.url}
        if self.headers:
            out["headers"] = dict(self.headers)
        if self.multipart is not None:
            out["body"] = {"kind": "multipart", **self.multipart}
        if self.start is not None or self.end is not None:
            out["range"] = {"start": self.start or 0, "end": self.end}
        return out


def check_bytes_per_day(value: Any) -> int:
    """The bytes for each day that the owner types: a whole number from 0 up to 2^53 - 1. 0 means no limit. The server and the page use the same check. Raises `TransferBadRequest`."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise _bad("Use a whole number of bytes. 0 means no limit.")
    if value < 0:
        raise _bad("The bytes for each day cannot be below 0. 0 means no limit.")
    if value > MAX_JSON_INT:
        raise _bad(f"The bytes for each day cannot be above {MAX_JSON_INT}.")
    return value


def check_key(value: Any) -> str | None:
    """The key that makes a start safe to send again: 8 to 64 letters, digits and `_ . : -`. None when there is none."""
    if value is None:
        return None
    if not isinstance(value, str) or not _KEY.match(value):
        raise _bad("The key must be 8 to 64 letters, digits and the signs _ . : -")
    return value


@dataclass(frozen=True)
class AudioInfo:
    """What `ctx.transfer.info` says about the audio of a recording: the size in bytes of the whole file (the first byte is 0), its type and its length in milliseconds."""

    recording_id: str
    size: int
    content_type: str
    duration_ms: int


@dataclass(frozen=True)
class Transfer:
    """One transfer. `state` is `running`, `done`, `failed` or `cancelled`. `done` means that an answer came: read `status` (the HTTP status of the service, 200 to 299 is `ok`).
    `answer` is the first 2,048 characters of the body of the answer, `headers` holds `etag`, `location`, `last-modified` and `content-type` when the service sent them.
    `bytes_sent` of `bytes_total` is the progress. `reason` is plain words for a transfer that did not finish. The address is never in it."""

    id: str
    state: str
    recording_id: str
    host: str
    method: str
    status: int | None = None
    answer: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    bytes_sent: int = 0
    bytes_total: int = 0
    reason: str = ""
    started_at: str = ""
    ended_at: str | None = None
    phase: str = "sending"  # while `running`: `preparing` (the server makes the file of the whole audio, so `bytes_sent` is 0) or `sending`

    @property
    def ok(self) -> bool:
        return self.state == "done" and self.status is not None and 200 <= self.status < 300

    @property
    def finished(self) -> bool:
        return self.state != "running"


def _transfer(j: Any) -> Transfer:
    try:
        return Transfer(str(j["id"]), str(j["state"]), str(j["recording_id"]), str(j["host"]), str(j["method"]), j.get("status"), str(j.get("answer", "")),
                        {str(k): str(v) for k, v in (j.get("headers") or {}).items()}, int(j.get("bytes_sent", 0)), int(j.get("bytes_total", 0)), str(j.get("reason", "")),
                        str(j.get("started_at", "")), j.get("ended_at"), str(j.get("phase", "sending")))
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise TryAgain("The server sent an answer that Texzel could not read.") from e


def _error_of(r) -> Exception:
    """The SDK error for an answer of the server. The server writes its own plain words, so the text is safe to show."""
    try:
        j = r.json()
        if not isinstance(j, dict):
            j = {}
    except ValueError:
        j = {}
    code = str(j.get("error", ""))
    text = str(j.get("message", ""))[:400]
    if code == "limit_bytes" or (r.status_code == 429 and code != "busy"):
        after = j.get("after")
        return TransferLimitReached(text, after=int(after) if isinstance(after, (int, float)) and not isinstance(after, bool) else 3600, resets_at=str(j.get("resets_at", "")))
    if code in ("busy", "not_ready", "preparing") or r.status_code == 503 and code == "":
        after = j.get("after")
        return TransferBusy(text or "Too many transfers run now. Try again in a little while.", after=int(after) if isinstance(after, (int, float)) and not isinstance(after, bool) else 5)
    if code in ("not_allowed", "paused", "recording_not_allowed", "host_not_allowed", "not_found") or r.status_code in (403, 404):
        return TransferNotAllowed(text or "This extension may not transfer that audio.")
    if code == "bad_request" or r.status_code == 422:
        return TransferBadRequest(text or "The request was refused.")
    if r.status_code >= 500:
        return TryAgain(f"The server answered {r.status_code}.")
    return Refused(text or f"The server refused the request ({r.status_code}).")


class Transfers:
    """`ctx.transfer`. Call it, or use its methods: `info`, `start`, `status`, `wait`, `cancel`."""

    def __init__(self, api: Any, sleep=time.sleep, clock=time.monotonic):
        self.api, self._sleep, self._clock = api, sleep, clock

    def info(self, recording_id: str) -> AudioInfo:
        """The size of the audio of a recording, so that you can plan the parts of a multipart upload. The server builds the file once and keeps it, so the first call for a long
        recording can take a few seconds."""
        path = f"{ROUTE}/audio/{_rid(recording_id)}"
        r = self.api.get(path)
        if r.status_code != 200:
            raise _error_of(r)
        try:
            j = r.json()
            return AudioInfo(str(j["recording_id"]), int(j["size"]), str(j["content_type"]), int(j.get("duration_ms", 0)))
        except (KeyError, TypeError, ValueError) as e:
            raise TryAgain("The server sent an answer that Texzel could not read.") from e

    def start(self, recording_id: str, request: dict | TransferRequest, key: str | None = None) -> Transfer:
        """Start a transfer and return at once with the state `running` (and `phase` `preparing` while the server makes the file of a long recording). The request is checked here and again on
        the server. `key` makes the start safe to send again: the server gives back the transfer that runs or arrived for the same key of the same extension and does not upload twice (after a failure the same key starts a new one). The SDK makes a new
        key for each call. Give your own (for example the recording id and the name of the target) to make a retry of the whole handler safe too."""
        body = check_request(request)
        wire = {"method": body["method"], "url": body["url"], "headers": body["headers"], "body": body["body"], "range": body["range"]}
        r = self.api.post(f"{ROUTE}/start", json={"recording_id": _rid(recording_id), "request": wire, "key": check_key(key) or uuid.uuid4().hex})
        if r.status_code not in (200, 202):
            raise _error_of(r)
        return _transfer(r.json())

    def status(self, transfer_id: str) -> Transfer:
        path = f"{ROUTE}/{_tid(transfer_id)}"
        r = self.api.get(path)
        if r.status_code != 200:
            raise _error_of(r)
        return _transfer(r.json())

    def cancel(self, transfer_id: str) -> Transfer:
        """Stop a transfer. It stops within a few seconds. A transfer that already ended stays as it ended."""
        path = f"{ROUTE}/{_tid(transfer_id)}/cancel"
        r = self.api.post(path)
        if r.status_code != 200:
            raise _error_of(r)
        return _transfer(r.json())

    def wait(self, transfer_id: str, seconds: float = 30.0) -> Transfer:
        """Read the state until the transfer ends or `seconds` pass. It returns the last state, which can still be `running`: call it again, or read `status` in a later call."""
        end = self._clock() + max(0.0, float(seconds))
        pause = 0.25
        while True:
            t = self.status(transfer_id)
            if t.finished or self._clock() >= end:
                return t
            self._sleep(min(pause, max(0.0, end - self._clock())))
            pause = min(pause * 1.6, 2.0)

    def __call__(self, recording_id: str, request: dict | TransferRequest, *, wait: float = 30.0, key: str | None = None) -> Transfer:
        """Start a transfer and wait for it for up to `wait` seconds. A long upload is still `running` after that: keep `result.id` and read `ctx.transfer.status(id)` later (a call of
        an extension has a time limit, and a transfer does not stop when the call ends). The errors are `TransferNotAllowed` (no `audio:read`, a recording that the extension may not
        read, a host that the owner did not approve, or the owner paused it), `TransferBadRequest` (the request is not valid), `TransferBusy` (too many at once) and
        `TransferLimitReached` (the daily total is used)."""
        t = self.start(recording_id, request, key)
        return t if wait <= 0 or t.finished else self.wait(t.id, wait)


def _rid(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 64 or not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        raise Refused("recording_id must be the id of a recording.")
    return value


def _tid(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise Refused("The transfer id is not valid.")
    return value
