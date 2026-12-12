"""`texzel ext dev`: your extension on your computer, as the runtime runs it, against a fake Texzel server (cli.md, build contract K6).

Everything runs as threads of one process, so Ctrl+C stops all of it. The proxy runs in report mode: it lets every request through and prints
each host that an install would block.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import codecheck, manifest as mf, protocol, risk, routes
from .oauthbrowser import inject_hosts

FAKE_TOKEN = "fake-sign-in-token"  # what `texzel ext dev` adds for a sign in that needs a browser: no real service is asked
DEV_DIR = ".texzel-dev"
FAKE_PORT = 8790


class FakeTexzel:
    """A fake Texzel API on 127.0.0.1. It answers lists with nothing and checks scopes like a server."""

    def __init__(self, scopes: set[str], port: int = FAKE_PORT):
        scopes_ = scopes

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                need = routes.scope_for(self.command, urlsplit(self.path).path)
                if need is None or (need and need not in scopes_):
                    code, body = 403, {"error": "missing_scope", "needs": need or "owner"}
                else:
                    code, body = 200, ({"version": "0.2.0"} if self.path.endswith("/version") else [])
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = do_DELETE = _do

        self.server = HTTPServer(("127.0.0.1", port), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class ReportTransport(httpx.BaseTransport):
    """Sends the request on, maybe to another address (`--route`), adds the sign in header, and reports a host that an install would block."""

    def __init__(self, allowed: set[str], routes_: dict[str, str], inject: dict, secret: str | None, report):
        self.allowed, self.routes, self.inject, self.secret, self.report = allowed, routes_, inject, secret, report
        self.inner = httpx.HTTPTransport()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = (request.url.host or "").lower()
        if host not in self.allowed:
            self.report(f"WOULD BLOCK {host}: add it to permissions.network.")
        named = {h.lower() for h in inject_hosts(self.inject)}
        if self.inject and self.secret is not None and host in named and (request.url.scheme == "https" or not self.inject.get("hosts")):  # a list of hosts is a browser sign in: https only
            request.headers[self.inject["header"]] = self.inject["format"].replace("{secret}", self.secret).replace("{basic}", base64.b64encode(self.secret.encode()).decode())
        if host in self.routes:
            target = urlsplit(self.routes[host])
            request.url = request.url.copy_with(scheme=target.scheme, host=target.hostname, port=target.port)
            request.headers["host"] = host
        return self.inner.handle_request(request)


class Dev:
    def __init__(self, root: Path, *, settings=None, secrets=None, routes_=None, port: int = 0, fake_port: int = FAKE_PORT, say=print):
        self.root = Path(root)
        self.manifest = mf.load(self.root)
        self.say = say
        self.settings = settings or {}
        self.secrets = dict(secrets or {})
        self.sign_in = self.secrets.pop("auth", None)
        if self.sign_in is None and (self.manifest.get("auth") or {}).get("type") in ("oauth2", "oauth2_device"):
            self.sign_in = FAKE_TOKEN  # a fake sign in: the proxy adds this token for the hosts of auth.inject, as the real one does after the owner signed in
            say("Fake sign in: the token is " + FAKE_TOKEN + ". Nothing is asked from the service.")
        self.routes = routes_ or {}
        perms = self.manifest.get("permissions") or {}
        self.fake = FakeTexzel(set(perms.get("data") or []), fake_port)
        self.dir = self.root / DEV_DIR
        self.dir.mkdir(exist_ok=True)
        self._ext = None
        self._mtime = 0.0
        self.port = port
        self.logs = self.dir / "logs.jsonl"

    def _newest(self) -> float:
        return max([p.stat().st_mtime for p in codecheck.source_files(self.root)] or [0.0])

    def ext(self):
        m = self._newest()
        if self._ext is None or m > self._mtime:
            self._ext = codecheck.import_entry(self.root, self.manifest["entry"])
            self._mtime = m
            self.say("Loaded " + self.manifest["entry"])
        return self._ext

    def start(self):
        self.fake.start()
        perms = self.manifest.get("permissions") or {}
        allowed = {h.lower() for h in risk.hosts(self.manifest) if not h.startswith("{")}
        for h in risk.hosts(self.manifest):
            if h.startswith("{settings."):
                u = self.settings.get(h[10:-1], "")
                if u:
                    allowed.add((urlsplit(u).hostname or "").lower())

        def http(_c):
            return httpx.Client(transport=ReportTransport(allowed, self.routes, (self.manifest.get("auth") or {}).get("inject") or {}, self.sign_in, self.say))

        def api(_c):
            return httpx.Client(base_url=f"http://127.0.0.1:{self.fake.port}", headers={"authorization": "Bearer dev-token"})

        self.ext()
        self.server, self.thread = protocol.serve(self.ext(), self.manifest, port=self.port, state_file=self.dir / "state.json", http_factory=http, api_factory=api, ext_provider=self.ext)
        self.port = self.server.server_address[1]
        (self.dir / "port").write_text(str(self.port))
        ctx = {"settings": self.settings, "secrets": self.secrets, "server": {"url": f"http://127.0.0.1:{self.fake.port}", "host": "127.0.0.1", "version": "0.2.0"},
               "connection": {"id": "default", "name": self.manifest["name"]}}
        self._set_context(ctx)
        self.say(f"Running {self.manifest['id']} {self.manifest['version']} against a fake server. Press Ctrl+C to stop.")

    def _set_context(self, ctx: dict):
        # the dev client sends the context in a header, as the runtime does
        (self.dir / "context.b64").write_text(base64.b64encode(json.dumps(ctx).encode()).decode())

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.fake.stop()
        for f in ("port", "context.b64"):
            (self.dir / f).unlink(missing_ok=True)

    def run_forever(self):
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def send(root: Path, path: str, body: dict, idempotency_key: str = "") -> tuple[int, dict]:
    """The client of `fire`, `call`: a request to the running `texzel ext dev`."""
    d = Path(root) / DEV_DIR
    if not (d / "port").is_file():
        raise ConnectionError("texzel ext dev is not running here. Start it in another terminal.")
    headers = {"texzel-context": (d / "context.b64").read_text()}
    if idempotency_key:
        headers["idempotency-key"] = idempotency_key
    r = httpx.post(f"http://127.0.0.1:{(d / 'port').read_text()}{path}", json=body, headers=headers, timeout=35)
    try:
        data = r.json()
    except ValueError:
        data = {"raw": r.text}
    with (d / "logs.jsonl").open("a") as f:
        for lvl, text in data.get("_log", []):
            f.write(json.dumps({"level": lvl, "text": text}) + "\n")
    return r.status_code, data
