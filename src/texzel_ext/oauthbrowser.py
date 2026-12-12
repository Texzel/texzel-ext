"""Browser sign in (OAuth 2.0 authorization code with PKCE, RFC 6749, 7636 and 9207), the part that does not depend on a host program.

An extension declares `auth.type: oauth2` and `permissions.oauth_device: true`, and the settings `client_id` and (if the service wants one) `client_secret` with `secret: true`. The owner
registers their own app at the service. Texzel runs the flow, keeps the tokens sealed, adds the access token to the requests of the extension itself and renews it. The extension never
sees a token.

This module holds the rules as pure functions, so Texzel's server, the test harness and `texzel ext validate` follow one text:

* `pkce`, `new_state`: the verifier, its S256 challenge and the `state`.
* `check_params`: the extra fields of the authorization address (`auth.authorize_params`). A short list of names is allowed. The names that the flow itself sets are refused.
* `authorize_address`: the address that the owner's browser opens.
* `client_auth`, `code_form`, `refresh_form`, `revoke_form`: what is sent to the service. The client secret goes in the form or as basic sign in (`auth.client_auth`).
* `check_callback` and `parse_address`: what came back (the redirect, or the address that the owner pasted). `state` is checked first and always. `iss` is checked when the manifest names an issuer.
* `read_body`, `parse_code_answer` and `parse_refresh_answer`: what the service answered. Hostile answers (too big, not JSON, HTML, missing fields, a negative or absurd expiry) are refused
  with a plain message and never change what is sealed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import secrets
import time
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from .oauthdevice import FlowError, Tokens, host_of, url_of, why  # noqa: F401 - the flows share one set of errors and tokens

MAX_BODY = 64 * 1024  # the most of an answer of the service that is read
MAX_TOKEN = 8192
STATE_TTL_S = 600  # a state lives 10 minutes and works once
MAX_PARAMS = 8
MAX_LIFE_S = 366 * 24 * 3600  # a longer life than this is cut: the token is renewed in time
RESERVED = ("redirect_uri", "state", "client_id", "client_secret", "scope", "response_type", "code_challenge", "code_challenge_method", "response_mode", "request", "request_uri", "nonce", "code")
ALLOWED = ("access_type", "prompt", "login_hint", "hd", "include_granted_scopes", "owner", "user_scope", "team", "audience", "resource", "display", "ui_locales", "max_age")
TOKEN_TYPES = ("bearer", "bot", "user")
_TOKEN_CHARS = re.compile(r"^[\x21-\x7e]+$")  # printable ASCII with no space: it goes into a header, so no line break and no space
_PARAM_VALUE = re.compile(r"^[^\x00-\x1f\x7f]{0,200}$")
_ERROR_CODE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_REFUSED = ("invalid_grant", "invalid_refresh_token", "token_revoked", "invalid_auth", "token_expired", "account_inactive", "unauthorized_client", "invalid_client")


# ---------------------------------------------------------------- the manifest
def check_params(params) -> list[tuple[str, str, str]]:
    """The problems of `auth.authorize_params` as (code path suffix, message, fix). An empty list is a good one."""
    if params is None:
        return []
    if not isinstance(params, dict):
        return [("", "authorize_params must be a mapping of names to text.", "Write it as name: value lines.")]
    out: list[tuple[str, str, str]] = []
    if len(params) > MAX_PARAMS:
        out.append(("", f"authorize_params has more than {MAX_PARAMS} names.", "Keep only the names that the service needs."))
    for name, value in params.items():
        if name in RESERVED:
            out.append((f"/{name}", f"{name} is set by Texzel itself and cannot be added.", f"Remove {name} from authorize_params."))
        elif name not in ALLOWED:
            out.append((f"/{name}", f"{name} is not one of the allowed names: {', '.join(ALLOWED)}.", f"Remove {name}, or ask in a pull request to texzel-ext for the name."))
        elif not isinstance(value, str) or not _PARAM_VALUE.match(value):
            out.append((f"/{name}", f"The value of {name} must be text of at most 200 characters with no control characters.", f"Change the value of {name}."))
    return out


def inject_hosts(inject) -> list[str]:
    """The hosts that `auth.inject` names: `hosts` (up to 5) or the single `host`."""
    if not isinstance(inject, dict):
        return []
    if isinstance(inject.get("hosts"), list):
        return [str(h) for h in inject["hosts"]]
    return [str(inject["host"])] if inject.get("host") else []


# ---------------------------------------------------------------- state and PKCE
def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce() -> tuple[str, str]:
    """A fresh (verifier, challenge). The verifier is 64 characters from 48 random bytes. The challenge is S256 of it."""
    verifier = secrets.token_urlsafe(48)
    return verifier, challenge_of(verifier)


def challenge_of(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode()).digest())


def new_state() -> str:
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------- the authorization address
def authorize_address(auth: dict, settings: dict, client_id: str, redirect_uri: str, state: str, challenge: str) -> str:
    """The address that the owner's browser opens. Names that the flow sets cannot be overwritten by `authorize_params`."""
    base = url_of(str(auth.get("authorize_url", "")), settings).split("#", 1)[0]
    sep = "," if auth.get("scope_separator") == "comma" else " "
    q = {"client_id": client_id, "redirect_uri": redirect_uri, "response_type": "code", "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    if auth.get("scopes"):
        q["scope"] = sep.join(auth["scopes"])
    for name, value in (auth.get("authorize_params") or {}).items():
        if name in RESERVED or name not in ALLOWED:
            raise FlowError(f"authorize_params may not hold {name}.", "misconfigured")
        q[name] = value
    return base + ("&" if "?" in base else "?") + urlencode(q, quote_via=quote)


# ---------------------------------------------------------------- what is sent to the service
def client_auth(auth: dict, client_id: str, client_secret: str) -> tuple[dict, dict]:
    """(fields for the form, headers). `body`: client_id and, when there is a secret, client_secret in the form. `basic`: the Authorization header, and no client_id in the form."""
    if auth.get("client_auth") == "basic":
        pair = f"{quote(client_id, safe='')}:{quote(client_secret, safe='')}"
        return {}, {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}
    return {"client_id": client_id, **({"client_secret": client_secret} if client_secret else {})}, {}


def code_form(auth: dict, client_id: str, client_secret: str, code: str, redirect_uri: str, verifier: str) -> tuple[dict, dict]:
    fields, headers = client_auth(auth, client_id, client_secret)
    return {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri, "code_verifier": verifier, **fields}, headers


def refresh_form(auth: dict, client_id: str, client_secret: str, refresh_token: str) -> tuple[dict, dict]:
    fields, headers = client_auth(auth, client_id, client_secret)
    return {"grant_type": "refresh_token", "refresh_token": refresh_token, **fields}, headers


def revoke_form(auth: dict, client_id: str, client_secret: str, token: str, hint: str = "") -> tuple[dict, dict]:
    fields, headers = client_auth(auth, client_id, client_secret)
    return {"token": token, **({"token_type_hint": hint} if hint else {}), **fields}, headers


# ---------------------------------------------------------------- what came back to the redirect
def _plain(params) -> dict[str, str]:
    return {str(k): str(v) for k, v in (params or {}).items()}


def check_callback(params: dict, state: str, issuer: str = "") -> str:
    """The `code` of a callback, or a FlowError. The state is checked first and in constant time, and a callback with a wrong or missing state is refused whatever else it holds.
    With an `issuer` the answer must carry the same `iss` (RFC 9207), so an answer of another service is refused."""
    p = _plain(params)
    got = p.get("state", "")
    if not got:
        raise FlowError("The answer has no state, so it was not made by this sign in. Nothing was connected.", "state")
    if not state or not hmac.compare_digest(got.encode(), state.encode()):
        raise FlowError("The state does not match this sign in. Start again from this page.", "state")
    if issuer and p.get("iss", "") != issuer:
        raise FlowError("The answer did not come from the service that this extension is set up for. Nothing was connected.", "issuer")
    err = p.get("error", "")
    if err:
        if err == "access_denied":
            raise FlowError("You said no at the service. Nothing was connected.", "denied")
        code = err if _ERROR_CODE.match(err) else "unknown"
        raise FlowError(f"The service refused the sign in ({code}).", "refused")
    code = p.get("code", "")
    if not code or len(code) > 2048 or not _TOKEN_CHARS.match(code):
        raise FlowError("The answer has no usable code. Start again from this page.", "refused")
    return code


def parse_address(text: str, redirect_uri: str) -> dict[str, str]:
    """The fields of what the owner pasted: the whole address from the browser bar, or only its query (`code=...&state=...`). A whole address must be the redirect address of this
    sign in. A field that appears twice is refused."""
    raw = (text or "").strip()
    if not raw or len(raw) > 4096:
        raise FlowError("Paste the whole address from the browser bar.", "address")
    if "://" in raw:
        a, b = urlsplit(raw), urlsplit(redirect_uri)
        if (a.scheme, a.hostname, a.port or 0, a.path.rstrip("/")) != (b.scheme, b.hostname, b.port or 0, b.path.rstrip("/")):
            raise FlowError(f"That is not the address that {b.hostname or 'the redirect'} opened. Copy the address from the browser bar after you said yes at the service.", "address")
        query = a.query
    else:
        query = raw.lstrip("?")
    pairs = parse_qsl(query, keep_blank_values=True)
    names = [k for k, _ in pairs]
    if len(set(names)) != len(names):
        raise FlowError("The address holds a field twice. Copy it again.", "address")
    return dict(pairs)


# ---------------------------------------------------------------- what the service answered
def read_body(content: bytes, content_type: str) -> dict:
    """The JSON object of an answer. Refused: more than 64 KB, anything that is not JSON (also HTML), and JSON that is not an object."""
    import json
    if len(content) > MAX_BODY:
        raise FlowError("The answer of the service is too big.", "invalid")
    if "json" not in (content_type or "").lower():
        raise FlowError("The service did not answer with JSON.", "invalid")
    try:
        body = json.loads(content.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise FlowError("The service did not answer with JSON.", "invalid") from e
    if not isinstance(body, dict):
        raise FlowError("The service did not answer with a JSON object.", "invalid")
    return body


def _token_text(value, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_TOKEN or not _TOKEN_CHARS.match(value):
        raise FlowError(f"The service sent a {name} that cannot be used.", "invalid")
    return value


def _life(body: dict, at: float) -> float:
    """The time stamp when the access token ends, or 0 when the service sends no expiry (Notion)."""
    if "expires_in" not in body or body["expires_in"] is None:
        return 0.0
    v = body["expires_in"]
    if isinstance(v, str) and re.fullmatch(r"\d{1,10}", v):
        v = int(v)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
        raise FlowError("The service sent an expiry that cannot be used.", "invalid")
    return at + min(float(v), MAX_LIFE_S)


def _account(body: dict) -> str:
    """Who or what was connected, for the page: a short name that the answer may hold (Notion `workspace_name`, Slack `team.name`, `email`). Never a token."""
    team = body.get("team") if isinstance(body.get("team"), dict) else {}
    for value in (body.get("workspace_name"), team.get("name"), body.get("email"), body.get("account")):
        if isinstance(value, str) and value.strip():
            return re.sub(r"[\x00-\x1f\x7f]", "", value.strip())[:80]
    return ""


def _scope(body: dict, default: str = "") -> str:
    s = body.get("scope")
    return s[:500] if isinstance(s, str) else default


def parse_code_answer(status: int, content: bytes, content_type: str, *, client_id: str, token_url: str, at: float | None = None) -> Tokens:
    """The tokens of the answer to the code. Slack answers `200` with `ok: false`; the others use an `error` field. Raises FlowError of kind `refused` or `invalid`."""
    t = at if at is not None else time.time()
    if status >= 500:
        raise FlowError(f"The service answered {status}.", "unreachable", status)
    if 300 <= status < 400:
        raise FlowError("The service sent the token request to another address. That is not followed.", "refused", status)
    body = read_body(content, content_type) if content else {}
    if body.get("ok") is False or body.get("error") or status >= 300:
        err = body.get("error") if isinstance(body.get("error"), str) else ""
        code = f" ({err})" if _ERROR_CODE.match(err) else ""
        desc = {"error_description": body["error_description"]} if isinstance(body.get("error_description"), str) else {}
        raise FlowError(why(desc, f"The service refused the sign in{code}."), "refused", status)
    kind = body.get("token_type")
    if kind is not None and (not isinstance(kind, str) or kind.lower() not in TOKEN_TYPES):
        raise FlowError("The service sent a kind of token that this version does not support.", "invalid")
    access = body.get("access_token")
    if access is None and isinstance(body.get("authed_user"), dict):
        access = body["authed_user"].get("access_token")
    access = _token_text(access, "access token")
    refresh = _token_text(body["refresh_token"], "refresh token") if body.get("refresh_token") not in (None, "") else ""
    return Tokens(access, refresh, _life(body, t), client_id, _scope(body), token_url=token_url, since=t, account=_account(body))


def parse_refresh_answer(status: int, content: bytes, content_type: str, old: Tokens, at: float | None = None) -> Tokens:
    """The renewed tokens. A new refresh token replaces the old one when the service sends one. Raises FlowError of kind `refused` when the service does not accept the saved
    sign in (the owner signs in again) and `unreachable` for a bad moment or an answer that cannot be used (the old tokens stay as they are)."""
    t = at if at is not None else time.time()
    if status >= 500 or status == 429:
        raise FlowError(f"The service answered {status}.", "unreachable", status)
    try:
        body = read_body(content, content_type) if content else {}
    except FlowError as e:
        if status in (400, 401):
            raise FlowError("The service did not accept your saved sign in. Sign in again.", "refused", status) from e
        raise FlowError(e.message, "unreachable", status) from e
    err = body.get("error") if isinstance(body.get("error"), str) else ""
    if err in _REFUSED or (status in (400, 401) and not body.get("access_token")):
        raise FlowError("The service did not accept your saved sign in. Sign in again.", "refused", status)
    if body.get("ok") is False or err or not body.get("access_token"):
        raise FlowError("The service did not give an access token.", "unreachable", status)
    try:
        access = _token_text(body["access_token"], "access token")
        refresh = _token_text(body["refresh_token"], "refresh token") if body.get("refresh_token") not in (None, "") else old.refresh_token
        life = _life(body, t)
    except FlowError as e:
        raise FlowError(e.message, "unreachable", status) from e
    kind = body.get("token_type")
    if kind is not None and (not isinstance(kind, str) or kind.lower() not in TOKEN_TYPES):
        raise FlowError("The service sent a kind of token that this version does not support.", "unreachable", status)
    return Tokens(access, refresh, life, old.client_id, _scope(body, old.scope), token_url=old.token_url, since=old.since, account=old.account)


def redact(text: str, *secrets_: str) -> str:
    """`text` with each secret (of at least 8 characters) replaced, for a log line or an error that may hold one."""
    for s in secrets_:
        if s and len(s) >= 8:
            text = text.replace(s, "[removed]")
    return text
