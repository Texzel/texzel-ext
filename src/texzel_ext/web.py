"""Web helpers for extension code: the call that every connector needs, paging, request signing and signature checks.

Every request goes through `ctx.http`, so the egress proxy still holds the extension to its hosts and adds the sign in. Nothing here opens its own connection,
takes code, or reads a file.

```python
from texzel_ext import web

data = web.call(ctx, "GET", "https://api.example.com/v1/lists")
for rows in web.pages(ctx, "https://api.example.com/v1/items", kind="cursor", items="data", next_path="meta.next"):
    ...
```
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import math
import re
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit

from .errors import NeedsSignIn, RateLimited, Refused, TryAgain

__all__ = ["call", "pages", "retry_after", "sigv4", "verify_hmac"]

MAX_RETRY_AFTER = 24 * 3600
SIGNIN_MESSAGE = "The service did not accept your key. Sign in again."
_DIGITS = re.compile(r"\d{1,9}(?:\.\d{1,6})?")
_LINK = re.compile(r"<([^>]*)>([^,]*)")


def retry_after(value: str | int | float | None, *, now: datetime | None = None, default: int = 60) -> int:
    """The number of seconds that a `Retry-After` header asks for. The header is a number of seconds or a date (RFC 9110). A missing, empty or unreadable value gives
    `default`, a date in the past gives 0, and no value is more than one day, so a service cannot make an extension wait for ever."""
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    if _DIGITS.fullmatch(text):
        seconds = math.ceil(float(text))
    else:
        try:
            when = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError, OverflowError):
            return default
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = math.ceil((when - (now or datetime.now(timezone.utc))).total_seconds())
    return max(0, min(seconds, MAX_RETRY_AFTER))


def _request(ctx: Any, method: str, url: str, *, signin: str = SIGNIN_MESSAGE, **kwargs: Any) -> Any:
    r = ctx.http.request(method, url, **kwargs)
    status = r.status_code
    if status in (401, 403):
        raise NeedsSignIn(signin)
    if status == 429:
        raise RateLimited(after=retry_after(r.headers.get("retry-after")))
    if status == 408 or status >= 500:
        raise TryAgain(f"The service answered {status}.")
    if status >= 400:
        raise Refused(f"The service refused the request: {r.text[:200]}")
    return r


def _json(r: Any) -> Any:
    try:
        return r.json()
    except ValueError:
        raise Refused("The service did not answer with JSON.") from None


def call(ctx: Any, method: str, url: str, *, signin: str = SIGNIN_MESSAGE, **kwargs: Any) -> Any:
    """Send one request with `ctx.http` and give back the JSON of the answer (`{}` when the answer has no body).

    `401` and `403` raise `NeedsSignIn(signin)`, `429` raises `RateLimited` with the seconds of `Retry-After` (a number or a date), `408` and `5xx` raise `TryAgain`,
    and any other error raises `Refused` with the start of the answer. `kwargs` go to `ctx.http.request` (`params`, `json`, `data`, `headers`)."""
    r = _request(ctx, method, url, signin=signin, **kwargs)
    return _json(r) if r.content else {}


def _dig(data: Any, path: str) -> Any:
    for key in filter(None, path.split(".")):
        if not isinstance(data, Mapping):
            return None
        data = data.get(key)
    return data


def _link_next(header: str | None) -> str | None:
    for m in _LINK.finditer(header or ""):
        if re.search(r'rel\s*=\s*"?next"?(?:\s|;|$|")', m.group(2)):
            return m.group(1)
    return None


def pages(ctx: Any, url: str, *, kind: Literal["link", "cursor", "page"] = "link", items: str = "", next_path: str = "next", cursor_param: str = "cursor",
          page_param: str = "page", start: int = 1, method: str = "GET", params: Mapping[str, Any] | None = None, max_pages: int = 50, max_seconds: float = 20.0,
          partial: bool = False, clock: Callable[[], float] = time.monotonic, signin: str = SIGNIN_MESSAGE, **kwargs: Any) -> Iterator[list]:
    """Read a list that comes in pages, and give each page (a list of rows) as it arrives. The three usual forms:

    * `kind="link"`: the answer names the next address, in the field `next_path` or in a `Link: <...>; rel="next"` header. The address must stay on the same host.
    * `kind="cursor"`: the answer has a cursor in `next_path`, and the next request sends it as the query value `cursor_param`.
    * `kind="page"`: the request sends the page number as `page_param`, from `start`, until a page has no rows.

    `items` is the dotted path of the list in the answer ("" when the answer is the list). The walk stops at `max_pages` or `max_seconds`. If a next page was still
    there, it raises `TryAgain` (so nothing is lost without a word), unless `partial=True`, which just stops."""
    host = urlsplit(url).netloc.lower()
    deadline = clock() + max_seconds
    query = dict(params or {})
    current, cursor, number = url, None, start
    more = True
    for count in range(max_pages):
        if count and clock() > deadline:
            break
        if kind == "cursor" and cursor is not None:
            query[cursor_param] = cursor
        elif kind == "page":
            query[page_param] = number
        r = _request(ctx, method, current, signin=signin, params=(query or None) if count == 0 or kind != "link" else None, **kwargs)
        data = _json(r) if r.content else {}
        rows = _dig(data, items)
        if rows is None and not items:
            rows = []
        if not isinstance(rows, list):
            raise Refused("The service answered with a list in a different place than expected.")
        yield rows
        if kind == "link":
            nxt = _dig(data, next_path) or _link_next(r.headers.get("link"))
            if not nxt:
                more = False
                break
            current = urljoin(current, str(nxt))
            if urlsplit(current).netloc.lower() != host:
                raise Refused("The service pointed to a next page on another host.")
        elif kind == "cursor":
            nxt = _dig(data, next_path)
            if not nxt or nxt == cursor:
                more = False
                break
            cursor = nxt
        else:
            if not rows:
                more = False
                break
            number += 1
    if more and not partial:
        raise TryAgain(f"The list has more than {max_pages} pages or took more than {max_seconds:g} seconds. Try again later.")


def _check_header(name: str, value: str) -> None:
    if "\r" in name or "\n" in name or "\r" in value or "\n" in value:
        raise ValueError("A header may not hold a line break.")


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4(method: str, url: str, *, region: str, access_key: str, secret_key: str, service: str = "s3", payload: bytes = b"", headers: Mapping[str, str] | None = None,
          session_token: str | None = None, now: datetime | None = None) -> dict[str, str]:
    """Sign a request with AWS Signature Version 4 (S3 and other AWS style services). It is HMAC and SHA-256 only, so `boto3` is not needed.

    Give the same `method`, `url`, `payload` and extra `headers` that you send. It returns the headers to add: `authorization`, `x-amz-date`, `x-amz-content-sha256`
    (S3 only) and `x-amz-security-token`. Keep the secret key in a secret setting (`ctx.secrets`), and send with `ctx.http`."""
    if not re.fullmatch(r"[a-z0-9-]{1,40}", region) or not re.fullmatch(r"[a-z0-9-]{1,40}", service):
        raise ValueError("The region and the service are lowercase letters, digits and dashes.")
    if not access_key or not secret_key or re.search(r"\s", access_key):
        raise ValueError("An access key and a secret key are needed.")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError("The address needs a scheme and a host.")
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    amz_date, day = moment.strftime("%Y%m%dT%H%M%SZ"), moment.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    added = {"x-amz-date": amz_date}
    if service == "s3":
        added["x-amz-content-sha256"] = payload_hash
    if session_token:
        added["x-amz-security-token"] = session_token
    signed: dict[str, str] = {"host": parts.netloc.lower()}
    for k, v in {**(headers or {}), **added}.items():
        _check_header(k, str(v))
        signed[k.lower().strip()] = re.sub(r"\s+", " ", str(v).strip())
    names = ";".join(sorted(signed))
    path = quote(unquote(parts.path or "/"), safe="/~")
    if service != "s3":
        path = quote(path, safe="/~")  # every other service encodes the path twice
    pairs = sorted((quote(k, safe="~"), quote(v, safe="~")) for k, v in parse_qsl(parts.query, keep_blank_values=True))
    request = "\n".join([method.upper(), path, "&".join(f"{k}={v}" for k, v in pairs), "".join(f"{k}:{signed[k]}\n" for k in sorted(signed)), names, payload_hash])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(request.encode("utf-8")).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode("utf-8"), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return {**added, "authorization": f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={names}, Signature={signature}"}


_ALGORITHMS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}


def verify_hmac(secret: str | bytes, body: str | bytes, signature: str, *, algorithm: Literal["sha1", "sha256", "sha512"] = "sha256", encoding: Literal["hex", "base64"] = "hex",
                prefix: str = "", signed_at: float | None = None, tolerance: float = 300.0, now: float | None = None) -> bool:
    """Is `signature` the HMAC of `body` under `secret`? The check takes the same time for a right and a wrong value. It returns False for a signature that is
    missing, has the wrong `prefix` (such as `"sha256="`), is not valid hex or base64, or does not match. It never raises for bad input from the sender.

    For a scheme that signs a time (Slack signs `v0:<time>:<body>`), build the text to sign yourself and give the time as `signed_at` (seconds since 1970). A time more
    than `tolerance` seconds from now is refused, which stops a replay of an old request."""
    if algorithm not in _ALGORITHMS:
        raise ValueError("The algorithm is sha1, sha256 or sha512.")
    if signed_at is not None and abs((time.time() if now is None else now) - signed_at) > tolerance:
        return False
    if not isinstance(signature, str) or not signature.startswith(prefix):
        return False
    given = signature[len(prefix):].strip()
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    msg = body.encode("utf-8") if isinstance(body, str) else body
    digest = hmac.new(key, msg, _ALGORITHMS[algorithm]).digest()
    try:
        got = bytes.fromhex(given) if encoding == "hex" else base64.b64decode(given, validate=True)
    except (ValueError, binascii.Error):
        return False
    return hmac.compare_digest(digest, got)
