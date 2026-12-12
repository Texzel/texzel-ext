"""A stand-in for a service with a browser sign in, as an httpx MockTransport (docs/extensions/testing.md). No test touches a real service.

    fake = FakeOAuthService("google", client_id="app-1", client_secret="s3cret")
    callback = fake.authorize(address)      # the owner's browser: opens the authorization address, says yes, gets the redirect address back
    fake.transport()                        # give this to the code that asks the token address

Three styles, each with the habits of the real service:

* `google`: the answer has a refresh token only when the address had `access_type=offline` and `prompt=consent`. The client secret is a form field. The answer carries `iss`.
* `notion`: the client secret is basic sign in at the token address. The token never ends and there is no refresh token.
* `slack`: the answer has its own shape (`ok`, `team`, `authed_user`), a refusal is a `200` with `ok: false`, and tokens end only when `rotate=True`.

The fake checks what a real one checks: the client, the secret, the redirect address, that the code is used once, and the PKCE verifier against the S256 challenge. `calls` lists each request
of the token address as (path, form, headers), so a test can see where a secret went. `hostile` makes the next answer one of `huge`, `html`, `notjson`, `missing`, `negative`, `array`, `redirect`, `badtoken`.
"""

from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

import httpx


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


class FakeOAuthService:
    def __init__(self, style: str = "google", *, client_id: str = "client-1", client_secret: str = "", host: str = "oauth.example.test", expires_in: int = 3600, rotate: bool = False,
                 issuer: str = ""):
        self.style, self.client_id, self.client_secret, self.host, self.expires_in, self.rotate = style, client_id, client_secret, host, expires_in, rotate
        self.issuer = issuer or (f"https://{host}" if style == "google" else "")
        self.codes: dict[str, dict] = {}
        self.calls: list[tuple[str, dict, dict]] = []
        self.revoked_tokens: list[str] = []
        self.refused = False  # every renewal answers invalid_grant (the owner took the access away)
        self.hostile = ""
        self.n = 0
        self.access_token = ""
        self.refresh_token = ""
        self.refresh_tokens: set[str] = set()
        self.last_authorize: dict[str, str] = {}

    # ----- the browser leg: the owner opens the address, says yes, and the service sends the browser to the redirect address -----
    def authorize(self, address: str, *, approve: bool = True, state: str | None = None, iss: str | None = None, extra: dict | None = None) -> str:
        """The redirect address that the browser is sent to. The fake refuses a bad request as a real service shows an error page (it raises ValueError)."""
        u = urlsplit(address)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        self.last_authorize = q
        if q.get("client_id") != self.client_id:
            raise ValueError("unknown client_id")
        if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" or not q.get("code_challenge") or not q.get("state"):
            raise ValueError("the request has no PKCE or no state")
        if not q.get("redirect_uri", "").startswith(("http://", "https://")):
            raise ValueError("bad redirect_uri")
        out = {"state": q["state"] if state is None else state}
        if self.issuer and iss != "":
            out["iss"] = iss or self.issuer
        if not approve:
            out["error"] = "access_denied"
        else:
            code = f"code-{len(self.codes) + 1}"
            offline = q.get("access_type") == "offline" and q.get("prompt") == "consent"
            self.codes[code] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"], "offline": offline, "used": False, "scope": q.get("scope", "")}
            out["code"] = code
        return q["redirect_uri"] + ("&" if "?" in q["redirect_uri"] else "?") + urlencode({**out, **(extra or {})}, quote_via=quote)

    # ----- the token address -----
    def _tokens(self, offline: bool, scope: str = "", renew: bool = False) -> dict:
        self.n += 1
        self.access_token = f"access-{self.n}"
        body: dict
        if self.style == "notion":
            return {"access_token": self.access_token, "token_type": "bearer", "bot_id": "bot-1", "workspace_name": "Home notes", "workspace_id": "w-1", "owner": {"type": "user"}}
        has_refresh = offline if self.style == "google" else self.rotate
        if has_refresh and (self.style == "google" and not self.refresh_token or self.style == "slack"):
            self.refresh_token = f"refresh-{self.n}"
            self.refresh_tokens.add(self.refresh_token)
        if self.style == "slack":
            body = {"ok": True, "access_token": self.access_token, "token_type": "bot", "scope": scope, "bot_user_id": "U1", "app_id": "A1", "team": {"name": "Home team", "id": "T1"},
                    "authed_user": {"id": "U2"}}
            if self.rotate:
                body.update(refresh_token=self.refresh_token, expires_in=self.expires_in)
            return body
        body = {"access_token": self.access_token, "expires_in": self.expires_in, "scope": scope, "token_type": "Bearer"}
        if has_refresh and self.refresh_token and not renew:  # Google gives the refresh token once, at the sign in, and never again
            body["refresh_token"] = self.refresh_token
        return body

    def _error(self, error: str, status: int = 400) -> httpx.Response:
        return httpx.Response(200 if self.style == "slack" else status, json={"ok": False, "error": error} if self.style == "slack" else {"error": error})

    def _hostile(self) -> httpx.Response | None:
        kind, self.hostile = self.hostile, ""
        if not kind:
            return None
        good = self._tokens(True)
        if kind == "huge":
            return httpx.Response(200, json={**good, "padding": "x" * 200_000})
        if kind == "html":
            return httpx.Response(200, content=b"<html><body>Sign in again</body></html>", headers={"content-type": "text/html"})
        if kind == "notjson":
            return httpx.Response(200, content=b"access_token=abc&token_type=bearer", headers={"content-type": "application/json"})
        if kind == "missing":
            return httpx.Response(200, json={"token_type": "bearer"})
        if kind == "negative":
            return httpx.Response(200, json={**good, "expires_in": -5})
        if kind == "array":
            return httpx.Response(200, json=[good])
        if kind == "badtoken":
            return httpx.Response(200, json={**good, "access_token": "line\r\nX-Evil: 1"})
        if kind == "redirect":
            return httpx.Response(302, headers={"location": "https://evil.example.test/steal"})
        return None

    def handle(self, request: httpx.Request) -> httpx.Response:
        form = dict(parse_qsl(request.content.decode(), keep_blank_values=True)) if request.content else {}
        headers = {k.lower(): v for k, v in request.headers.items()}
        path = request.url.path
        self.calls.append((path, form, headers))
        client_id, secret = form.get("client_id", ""), form.get("client_secret", "")
        if headers.get("authorization", "").lower().startswith("basic "):
            pair = base64.b64decode(headers["authorization"][6:]).decode()
            cid, _, sec = pair.partition(":")
            client_id, secret = unquote(cid), unquote(sec)
        elif self.style == "notion" and self.client_secret:
            return self._error("invalid_client", 401)
        if client_id != self.client_id or secret != self.client_secret:
            return self._error("invalid_client", 401)
        if path.endswith("/revoke"):
            self.revoked_tokens.append(form.get("token", ""))
            return httpx.Response(200, json={})
        if (hostile := self._hostile() if form.get("grant_type") in ("authorization_code", "refresh_token") else None) is not None:
            return hostile
        if form.get("grant_type") == "authorization_code":
            c = self.codes.get(form.get("code", ""))
            if c is None or c["used"]:
                return self._error("invalid_grant")
            c["used"] = True
            if form.get("redirect_uri") != c["redirect_uri"] or not form.get("code_verifier") or _challenge(form["code_verifier"]) != c["challenge"]:
                return self._error("invalid_grant")
            return httpx.Response(200, json=self._tokens(c["offline"], c["scope"]))
        if form.get("grant_type") == "refresh_token":
            if self.refused or form.get("refresh_token") not in self.refresh_tokens:
                return self._error("invalid_grant")
            if self.style == "slack" or self.rotate:
                self.refresh_tokens.discard(form["refresh_token"])
                self.refresh_token = ""
            return httpx.Response(200, json=self._tokens(True, renew=self.style == "google"))
        return self._error("unsupported_grant_type")

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)


def decode_form(content: bytes) -> dict:
    """The fields of a form body, for a test that looks at `calls`."""
    return dict(parse_qsl(content.decode(), keep_blank_values=True))


__all__ = ["FakeOAuthService", "decode_form"]
