"""A stand-in for a service that signs in with a device code, as an httpx MockTransport (docs/extensions/testing.md). No test touches a real service.

    fake = FakeDeviceService(client_id="my-app")
    fake.transport()          # give this to the code that asks the service
    fake.approve()            # the owner typed the code: the next poll gives the tokens
    fake.script = ["slow_down", "pending", "approved"]   # or script each poll, one answer each

It keeps what a real service has: the code, the interval, the access token that ends, and a refresh token that is replaced at each renewal (`rotate=True`). `revoked=True`
makes every renewal answer `invalid_grant`. `calls` lists what it was asked, as (path, form), so a test can see that no secret went where it should not.
"""

from __future__ import annotations

import httpx

from .oauthdevice import DEVICE_GRANT


class FakeDeviceService:
    def __init__(self, client_id: str = "client-1", expires_in: int = 3600, rotate: bool = True, host: str = "login.example.test"):
        self.client_id, self.expires_in, self.rotate, self.host = client_id, expires_in, rotate, host
        self.script: list[str] = []  # one of pending, slow_down, approved, expired, declined, denied, down. Empty: pending until `approve()`
        self.approved = False
        self.revoked = False
        self.n = 0  # tokens made so far
        self.calls: list[tuple[str, dict]] = []
        self.refresh_token = ""
        self.access_token = ""

    def approve(self) -> None:
        self.approved = True

    def _tokens(self) -> dict:
        self.n += 1
        self.access_token = f"access-{self.n}"
        if self.rotate or not self.refresh_token:
            self.refresh_token = f"refresh-{self.n}"
        return {"access_token": self.access_token, "refresh_token": self.refresh_token, "expires_in": self.expires_in, "token_type": "Bearer"}

    def handle(self, request: httpx.Request) -> httpx.Response:
        form = dict(httpx.QueryParams(request.content.decode())) if request.content else {}
        path = request.url.path
        self.calls.append((path, form))
        if form.get("client_id") != self.client_id:
            return httpx.Response(400, json={"error": "invalid_client", "error_description": "AADSTS700016: Application not found"})
        if path.endswith("/devicecode"):
            return httpx.Response(200, json={"device_code": "DEVICE-SECRET", "user_code": "ABCD-1234", "verification_uri": f"https://{self.host}/device", "expires_in": 900, "interval": 5})
        if form.get("grant_type") == "refresh_token":
            if self.revoked or form.get("refresh_token") != self.refresh_token:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(200, json=self._tokens())
        if form.get("grant_type") == DEVICE_GRANT:
            step = self.script.pop(0) if self.script else ("approved" if self.approved else "pending")
            if step == "approved":
                return httpx.Response(200, json=self._tokens())
            if step == "down":
                return httpx.Response(503, json={})
            return httpx.Response(400, json={"error": {"pending": "authorization_pending", "slow_down": "slow_down", "expired": "expired_token", "declined": "authorization_declined",
                                                       "denied": "access_denied"}.get(step, step)})
        return httpx.Response(404)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)
