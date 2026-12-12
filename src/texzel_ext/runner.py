"""The process that the extension runtime starts for one extension: `python -m texzel_ext.runner`.

It reads where things are from the environment (set by the runtime, never by the extension), loads the package's manifest and code, and runs the SDK's
server on a Unix socket. `ctx.http` sends absolute-form requests to the egress proxy, which adds the sign in. The process has no secret in its environment:
settings and secrets arrive with each call, in the `texzel-context` header, and the sign in secret never arrives at all.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import codecheck, manifest as mf, protocol

UPSTREAM = "texzel-upstream"


class RetryTransport(httpx.BaseTransport):
    """`ctx.api`: a 429 from Texzel (more than 10 calls a second) is waited out and tried again, up to 3 times. The server refused it before it did anything, so it is safe to send again.
    A 429 with the header `X-Texzel-Limit` is a daily limit (the AI model): it is returned at once."""

    TRIES, MAX_WAIT = 3, 5.0

    def __init__(self, inner: httpx.BaseTransport | None = None, sleep=time.sleep):
        self.inner, self.sleep = inner or httpx.HTTPTransport(), sleep

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        for attempt in range(self.TRIES + 1):
            resp = self.inner.handle_request(request)
            if resp.status_code != 429 or attempt == self.TRIES or "x-texzel-limit" in resp.headers:  # a daily limit does not end in a second, so waiting would only repeat the refusal
                return resp
            resp.read()
            resp.close()
            try:
                wait = float(resp.headers.get("retry-after", "1"))
            except ValueError:
                wait = 1.0
            self.sleep(min(max(wait, 0.0), self.MAX_WAIT))
        return resp

    def close(self) -> None:
        self.inner.close()


class ProxyTransport(httpx.BaseTransport):
    """Turns `https://host/path` into a plain HTTP request to the proxy with the absolute address in the request line and `texzel-upstream: https`.
    The proxy makes the TLS connection to the service itself, so it can add the sign in header."""

    def __init__(self, proxy_url: str):
        self.proxy_url = proxy_url
        self.inner = httpx.HTTPTransport(proxy=proxy_url)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            request.headers[UPSTREAM] = "https"
            request.url = request.url.copy_with(scheme="http")
        return self.inner.handle_request(request)

    def close(self) -> None:
        self.inner.close()


def load_package(root: Path) -> tuple[dict, object]:
    for wheel in sorted((root / "wheels").glob("*.whl")):
        sys.path.insert(0, str(wheel))  # pure python wheels import as zip files
    code = root / "code"
    sys.path.insert(0, str(code))
    man = mf.load(root)
    mod, _, name = man["entry"].partition(":")
    import importlib
    return man, getattr(importlib.import_module(mod), name)


def main() -> int:
    root = Path(os.environ["TEXZEL_EXT_ROOT"])
    sock = os.environ["TEXZEL_EXT_SOCKET"]
    state = Path(os.environ["TEXZEL_EXT_STATE"]) / "state.json"
    proxy = os.environ.get("HTTPS_PROXY", "")
    man, ext = load_package(root)

    def http(_ctx):
        return httpx.Client(transport=ProxyTransport(proxy), timeout=25) if proxy else httpx.Client(timeout=25)

    def api(c):
        a = c.get("api") or {}
        return httpx.Client(base_url=a.get("url", ""), headers={"authorization": f"Bearer {a.get('token', '')}"}, timeout=25, transport=RetryTransport())

    server, thread = protocol.serve(ext, man, unix_socket=sock, state_file=state, http_factory=http, api_factory=api)
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
