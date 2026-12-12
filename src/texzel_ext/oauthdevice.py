"""Sign in with a device code (OAuth 2.0 device authorization grant, RFC 8628), the part that does not depend on a host program (build contract E6).

An extension declares `auth.type: oauth2_device` and `permissions.oauth_device: true` in its manifest, and a setting `client_id` (the application of the owner, a public client with no
secret). Texzel runs the flow. The extension never sees a token: the egress proxy adds the access token to each request, and Texzel keeps the refresh token sealed and renews both.

This module holds the rules, as pure functions that take a response and give a decision, so Texzel's server, the test harness and `texzel ext dev` all follow one text:

* `url_of(template, settings)`: `device_url` and `token_url` may hold `{settings.<name>}` in the path (for example a tenant). The host is fixed text. The value is checked, so it
  cannot add a slash, a query or a second host.
* `device_form`, `poll_form`, `refresh_form`: the form that is sent to the service.
* `parse_device`, `parse_poll`, `parse_refresh`: what the answer means. `parse_poll` keeps the interval (`slow_down` adds 5 seconds) and ends the try with a plain message for an
  expired, declined or refused code.
* `Tokens`: what is sealed after the owner signed in (`access_token`, `refresh_token`, `expires_at` as a time stamp, `client_id`) and the rule of when to renew (60 seconds early).
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
SLOW_DOWN_S = 5
EARLY_S = 60
_REF = re.compile(r"\{settings\.([a-z][a-z0-9_]*)\}")
_SAFE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")

# Words for the codes that people meet most (Microsoft Entra). The answer of any other service has its own `error_description`, cut to 300 characters.
KNOWN = (
    (("AADSTS700016",), "The service does not know this application ID. Check it where you registered the app"),
    (("AADSTS50199", "AADSTS53003", "AADSTS50097", "AADSTS70002"), "Your organisation does not let you sign in with a code. Ask the person who runs your account"),
)


class FlowError(Exception):
    """The flow cannot go on, in plain words. `kind` is `misconfigured` (the manifest or a setting is wrong), `refused` (the service said no) or `unreachable`."""

    def __init__(self, message: str, kind: str = "refused", status: int = 0):
        super().__init__(message)
        self.message, self.kind, self.status = message, kind, status


def url_of(template: str, settings: dict) -> str:
    """The address with each `{settings.<name>}` replaced. A value may hold letters, digits, dot, dash and underscore only, so it stays inside its path part."""
    def put(m: re.Match) -> str:
        v = str(settings.get(m.group(1)) or "").strip()
        if not _SAFE.match(v):
            raise FlowError(f"The setting {m.group(1)} is missing or has a character that is not allowed in a sign in address.", "misconfigured")
        return v

    host_part = template.split("://", 1)[-1].split("/", 1)[0]
    if "{" in host_part or not template.startswith("https://"):
        raise FlowError("The sign in address must start with https:// and have a fixed host.", "misconfigured")
    return _REF.sub(put, template)


def host_of(template: str) -> str:
    return (urlsplit(template.replace("{", "x").replace("}", "x")).hostname or "").lower()


def why(body: dict, default: str) -> str:
    text = str(body.get("error_description") or "")[:300]
    for codes, words in KNOWN:
        if any(c in text for c in codes):
            return words
    return default


def device_form(auth: dict, client_id: str) -> dict:
    return {"client_id": client_id, "scope": " ".join(auth.get("scopes") or [])}


def poll_form(client_id: str, device_code: str) -> dict:
    return {"grant_type": DEVICE_GRANT, "client_id": client_id, "device_code": device_code}


def refresh_form(auth: dict, client_id: str, refresh_token: str) -> dict:
    return {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token, "scope": " ".join(auth.get("scopes") or [])}


@dataclass
class Device:
    """What the owner needs: type `user_code` at `verification_uri`. `device_code` is kept sealed and never shown."""

    device_code: str
    user_code: str
    verification_uri: str
    expires_at: float
    interval: int = 5

    def public(self) -> dict:
        return {"user_code": self.user_code, "verification_uri": self.verification_uri, "expires_at": self.expires_at, "interval": self.interval}


@dataclass
class Tokens:
    access_token: str
    refresh_token: str
    expires_at: float
    client_id: str = ""
    scope: str = field(default="")
    token_url: str = ""  # browser sign in: the address that gave these tokens. The refresh token is sent nowhere else
    since: float = 0.0  # browser sign in: the time stamp of the sign in
    account: str = ""  # browser sign in: a short name of what was connected, when the service says it

    def due(self, at: float | None = None) -> bool:
        """Is the access token over, or about to be (60 seconds early)? `expires_at` 0 means the service sends no expiry (Notion): never.
        With no access token yet (only a refresh token that was moved here from an older version) it is always due."""
        if not self.access_token:
            return True
        if self.expires_at <= 0:
            return False
        return (at if at is not None else time.time()) >= self.expires_at - EARLY_S

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Tokens":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


def parse_device(status: int, body: dict, at: float | None = None) -> Device:
    if status >= 500:
        raise FlowError(f"The service answered {status}.", "unreachable", status)
    if status >= 400 or "device_code" not in body:
        raise FlowError(why(body, "The service did not give a code."), "misconfigured", status)
    t = at if at is not None else time.time()
    return Device(body["device_code"], body["user_code"], body.get("verification_uri") or body.get("verification_url") or "", t + int(body.get("expires_in", 900)), int(body.get("interval", 5)))


@dataclass
class Poll:
    """One step. `state` is `pending` (ask again after `interval`), `done` (`tokens` is set) or `ended` (`message` says why, in plain words)."""

    state: str
    interval: int
    message: str = ""
    tokens: Tokens | None = None


def parse_poll(status: int, body: dict, interval: int, client_id: str, at: float | None = None) -> Poll:
    t = at if at is not None else time.time()
    err = body.get("error")
    if err == "authorization_pending":
        return Poll("pending", interval)
    if err == "slow_down":
        return Poll("pending", interval + SLOW_DOWN_S)
    if err == "expired_token":
        return Poll("ended", interval, "The code expired. Ask for a new one.")
    if err in ("authorization_declined", "access_denied"):
        return Poll("ended", interval, "You said no at the service. Nothing was connected.")
    if status >= 500:
        return Poll("pending", interval)  # the service has a bad moment: ask again
    if err or status >= 400 or "access_token" not in body:
        return Poll("ended", interval, why(body, "The service refused the sign in. Ask for a new code."))
    return Poll("done", interval, tokens=Tokens(body["access_token"], body.get("refresh_token", ""), t + int(body.get("expires_in", 3600)), client_id, body.get("scope", "")))


def parse_refresh(status: int, body: dict, old: Tokens, at: float | None = None) -> Tokens:
    """The renewed tokens. The new refresh token replaces the old one when the service sends one (Microsoft rotates it), and the old one stays when it does not.
    Raises FlowError of kind `refused` when the service does not accept the sign in any more (the owner must sign in again), and `unreachable` for a bad moment of the service."""
    if status >= 500 or status == 429:
        raise FlowError(f"The service answered {status}.", "unreachable", status)
    if body.get("error") == "invalid_grant" or (status in (400, 401) and "access_token" not in body):
        raise FlowError("The service did not accept your saved sign in. Sign in again.", "refused", status)
    if "access_token" not in body:
        raise FlowError("The service did not give an access token.", "unreachable", status)
    t = at if at is not None else time.time()
    return Tokens(body["access_token"], body.get("refresh_token") or old.refresh_token, t + int(body.get("expires_in", 3600)), old.client_id, body.get("scope", old.scope))
