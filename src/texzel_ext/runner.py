"""The process that the extension runtime starts for one extension: `python -m texzel_ext.runner`.

It reads where things are from the environment (set by the runtime, never by the extension), loads the package's manifest and code, and runs the SDK's
server on a Unix socket. `ctx.http` sends absolute-form requests to the egress proxy, which adds the sign in. The process has no secret in its environment:
settings and secrets arrive with each call, in the `texzel-context` header, and the sign in secret never arrives at all.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import codecheck, manifest as mf, protocol

UPSTREAM = "texzel-upstream"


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
        return httpx.Client(base_url=a.get("url", ""), headers={"authorization": f"Bearer {a.get('token', '')}"}, timeout=25)

    server, thread = protocol.serve(ext, man, unix_socket=sock, state_file=state, http_factory=http, api_factory=api)
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
