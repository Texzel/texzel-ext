"""The one protocol (build contract D8, F1 to F3). Texzel sends the same requests to a remote extension over HTTPS and to a code extension over a
local socket. `dispatch` is the code path of the second: it takes a request address and a body, and calls your handlers.

Addresses: /events, /actions/<id>, /schedules/<name>, /webhooks/<name>, /test, /options/<setting>, /lifecycle, /hooks/<point>, /tasks/create, /tasks/update, /tasks/delete, /tasks/list,
/calendar/list, /calendar/create, /calendar/delete. The answers are the bodies of docs/extensions/remote-extensions.md and connectors.md.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socketserver
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

from jsonschema import Draft202012Validator

from .errors import ExtError, RateLimited, SchemaError, TryAgain
from .ext import Ctx, Extension, State, TaskConnector, CalendarSource, health_of
from .models import CalendarEntry, Decision, Event, Health, Item, Items, Link, Option, Task
from .schedules import More, Run
from .webhooks import Webhook


@dataclass
class Reply:
    status: int = 200
    body: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    state: dict | None = None  # the new state, when the call succeeded and changed it
    log: list = field(default_factory=list)
    ok: bool = True
    notices: list = field(default_factory=list)  # (title, message) pairs of `ctx.notice`, kept only when the handler succeeded


def _error_reply(err: Exception, ctx: Ctx) -> Reply:
    if isinstance(err, ExtError):
        body = {"error": err.kind, "message": err.message}
        headers = {}
        if isinstance(err, RateLimited):
            headers["retry-after"] = str(err.after)
            body["after"] = err.after
        return Reply(err.http, body, headers, None, ctx.log.lines, False)
    # any other exception counts as TryAgain (J4), and the runtime counts it as a failure (3 in an hour stop the extension)
    return Reply(TryAgain.http, {"error": "transient", "message": str(err)[:4000], "unexpected": True}, {}, None, ctx.log.lines, False)


def _check(schema: dict | None, value, where: str) -> None:
    if not schema:
        return
    errs = sorted(Draft202012Validator(schema).iter_errors(value), key=lambda e: list(map(str, e.absolute_path)))
    if errs:
        e = errs[0]
        raise SchemaError(f"{where}: {e.message}", "/" + "/".join(str(p) for p in e.absolute_path))


def action_schemas(manifest: dict, action_id: str) -> tuple[dict | None, dict | None]:
    for a in manifest.get("actions") or []:
        if a.get("id") == action_id:
            return a.get("inputs"), a.get("output")
    return None, None


def dispatch(ext: Extension, manifest: dict, path: str, body: dict, make_ctx: Callable[[dict], Ctx]) -> Reply:
    """Run one request. State changes are kept only when the handler returns without an error (D9)."""
    ctx = make_ctx(body)
    try:
        answer = _route(ext, manifest, path, body, ctx)
    except SchemaError as e:
        return Reply(422, {"error": "invalid", "message": str(e), "path": e.path}, {}, None, ctx.log.lines, False)
    except Exception as e:  # noqa: BLE001 - every handler error must become an answer
        return _error_reply(e, ctx)
    status, out = answer if isinstance(answer, tuple) else (200, answer)
    return Reply(status, out, {}, ctx.state.data if ctx.state.dirty else None, ctx.log.lines, True, [list(n) for n in ctx.notices])


def _task_of(d: dict) -> Task:
    names = Task.__dataclass_fields__
    d = {("title" if k == "text" else k): v for k, v in (d or {}).items()}
    return Task(**{k: v for k, v in d.items() if k in names})


def _route(ext: Extension, manifest: dict, path: str, body: dict, ctx: Ctx):
    path = "/" + path.strip("/")
    if path == "/events":
        event = Event.from_dict(body)
        fn = ext.handler_for(event.type)
        if fn is None:
            return {}
        fn(ctx, event)
        return {}
    if path.startswith("/actions/"):
        aid = path.split("/", 2)[2]
        fn = ext.action_handlers.get(aid)
        if fn is None:
            return 404, {"error": "invalid", "message": f"This extension has no action {aid}."}
        inputs_schema, output_schema = action_schemas(manifest, aid)
        inputs = body.get("inputs", {})
        _check(inputs_schema, inputs, "The inputs do not match the action")
        ctx.from_ai = bool(body.get("from_ai"))
        ctx.run = SimpleNamespace(**(body.get("run") or {"id": 0, "workflow_id": "", "step": ""}))
        out = fn(ctx, inputs) or {}
        _check(output_schema, out, "The answer does not match the output of the action")
        return {"output": out}
    if path.startswith("/schedules/"):
        name = path.split("/", 2)[2]
        fn = ext.schedule_handlers.get(name)
        if fn is None:
            return 404, {"error": "invalid", "message": f"This extension has no schedule {name}."}
        got = fn(ctx, Run.from_dict(body.get("run") or {"name": name}))
        return {"more": got.to_dict()} if isinstance(got, More) else {}
    if path.startswith("/webhooks/"):
        name = path.split("/", 2)[2]
        fn = ext.webhook_handlers.get(name)
        if fn is None:
            return 404, {"error": "invalid", "message": f"This extension has no webhook {name}."}
        fn(ctx, Webhook.from_dict(body.get("webhook") or {"name": name}))
        return {}
    if path == "/test":
        if ext.test_handler is None:
            return Health.ok().to_dict()
        try:
            got = ext.test_handler(ctx)
        except Exception as e:  # noqa: BLE001 - J4: an error in a test handler is a health
            return health_of(e).to_dict()
        return (got if isinstance(got, Health) else Health.ok()).to_dict()
    if path.startswith("/options/"):
        name = path.split("/", 2)[2]
        fn = ext.option_handlers.get(name)
        if fn is None:
            return 404, {"error": "invalid", "message": f"No options handler for {name}."}
        return {"options": [o.to_dict() if isinstance(o, Option) else o for o in fn(ctx)]}
    if path == "/lifecycle":
        return {}
    if path.startswith("/hooks/"):
        point = path.split("/", 2)[2]
        fn = ext.hook_handlers.get(point)
        if fn is None:
            return Decision.allow().to_dict()
        got = fn(ctx, body.get("payload", body))
        return (got if isinstance(got, Decision) else Decision.allow()).to_dict()
    if isinstance(ext, TaskConnector) and path.startswith("/tasks/"):
        return _task_route(ext, path, body, ctx)
    if isinstance(ext, CalendarSource) and path == "/calendar/list":
        events = ext.list_events(ctx, body.get("start", ""), body.get("end", ""))
        return {"events": [e.to_dict() for e in events if not e.private]}  # an event with private=True is never kept
    if isinstance(ext, CalendarSource) and path == "/calendar/create" and "create_event" in ext.connector_calls():
        return {"event": ext.create_event(ctx, CalendarEntry.from_dict(body.get("entry") or {})).to_dict()}
    if isinstance(ext, CalendarSource) and path == "/calendar/delete" and "delete_event" in ext.connector_calls():
        ext.delete_event(ctx, str(body.get("event_id", "")))
        return {}
    return 404, {"error": "invalid", "message": f"No handler for {path}."}


def _task_route(ext: TaskConnector, path: str, body: dict, ctx: Ctx):
    verb = path.rsplit("/", 1)[-1]
    if "link" in body:
        ctx.link = Link(**{k: v for k, v in (body.get("link") or {}).items() if k in Link.__dataclass_fields__})
    if verb == "create":
        return {"item": ext.create(ctx, _task_of(body["task"])).to_dict()}
    if verb == "update":
        ctx.link = ctx.link or Link(item_id=body.get("item_id", ""))
        ctx.link.item_id = body.get("item_id", "")
        return {"item": ext.update(ctx, body["item_id"], _task_of(body["task"])).to_dict()}
    if verb == "delete":
        ctx.link = ctx.link or Link(item_id=body.get("item_id", ""))
        ext.delete(ctx, body["item_id"])
        return {}
    if verb == "list":
        if "state" in body:  # a remote connector has no ctx.state: it gets back the object it returned last time (F7)
            ctx.state = State(body.get("state") or {})
        got = ext.list_items(ctx)
        if got is None:
            return 204, {}
        return {**got.to_dict(), "state": ctx.state.data}
    return 404, {"error": "invalid", "message": f"No handler for {path}."}


# ---------------------------------------------------------------- the small server in a code extension's process
def context_from_header(value: str) -> dict:
    return json.loads(base64.b64decode(value)) if value else {}


def make_ctx_factory(manifest: dict, state_file: Path | None, http_factory: Callable[[dict], object] | None = None, api_factory: Callable[[dict], object] | None = None) -> Callable[[dict], Ctx]:
    """The `ctx` of a code extension: settings and secrets come in the `texzel-context` header the runtime adds, the state lives in `state_file`."""
    current: dict = {}

    def make(body: dict) -> Ctx:
        c = current
        state = State(json.loads(state_file.read_text()) if state_file and state_file.is_file() else {})
        srv = c.get("server") or {}
        ctx = Ctx(settings=c.get("settings", {}), secrets=c.get("secrets", {}), state=state, idempotency_key=c.get("idempotency_key", ""),
                  connection=SimpleNamespace(**(c.get("connection") or {"id": "default", "name": ""})),
                  extension=SimpleNamespace(id=manifest.get("id", ""), version=manifest.get("version", "")),
                  server=SimpleNamespace(url=srv.get("url", ""), host=srv.get("host", ""), version=srv.get("version", "")))
        if http_factory:
            ctx.http = http_factory(c)
        if api_factory:
            ctx.api = api_factory(c)
        if c.get("credentials"):
            ctx.credentials = SimpleNamespace(**c["credentials"])
        ctx.notices_allowed = bool((manifest.get("permissions") or {}).get("notices"))
        return ctx

    make.current = current  # type: ignore[attr-defined]
    return make


def serve(ext: Extension, manifest: dict, *, unix_socket: str | None = None, host: str = "127.0.0.1", port: int = 0, state_file: Path | None = None,
          http_factory=None, api_factory=None, ext_provider: Callable[[], Extension] | None = None) -> tuple[HTTPServer, threading.Thread]:
    """Start the SDK's server for a code extension on a Unix socket (the runtime) or a TCP port (`texzel ext dev`). Returns (server, thread)."""
    factory = make_ctx_factory(manifest, state_file, http_factory, api_factory)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: D401 - silence
            pass

        def do_POST(self):
            n = int(self.headers.get("content-length", "0") or 0)
            raw = self.rfile.read(n) if n else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except ValueError:
                return self._send(Reply(400, {"error": "invalid", "message": "The body is not JSON."}))
            factory.current.clear()  # type: ignore[attr-defined]
            factory.current.update(context_from_header(self.headers.get("texzel-context", "")))  # type: ignore[attr-defined]
            if idem := self.headers.get("idempotency-key"):
                factory.current["idempotency_key"] = idem  # type: ignore[attr-defined]
            reply = dispatch(ext_provider() if ext_provider else ext, manifest, self.path, body, factory)
            if reply.ok and reply.state is not None and state_file:
                tmp = state_file.with_suffix(".tmp")
                tmp.write_text(json.dumps(reply.state))
                os.replace(tmp, state_file)
            self._send(reply)

        def _send(self, reply: Reply):
            extra = {k: v for k, v in (("_log", [list(x) for x in reply.log]), ("_notices", reply.notices)) if v}
            data = json.dumps({**reply.body, **extra} if extra else reply.body).encode()
            self.send_response(reply.status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            for k, v in reply.headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

    if unix_socket:
        class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

            def get_request(self):
                req, _ = super().get_request()
                return req, ("local", 0)

            def server_bind(self):
                socketserver.UnixStreamServer.server_bind(self)
                self.server_name, self.server_port = "local", 0

        if os.path.exists(unix_socket):
            os.unlink(unix_socket)
        server = UnixServer(unix_socket, Handler)
        os.chmod(unix_socket, 0o660)
    else:
        class Tcp(socketserver.ThreadingMixIn, HTTPServer):
            daemon_threads = True
        server = Tcp((host, port), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, t
