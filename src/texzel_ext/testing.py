"""The test harness (docs/extensions/testing.md, build contract J5 to J7): handlers run with no Texzel server and no network."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx

from . import eventscope, fixtures, manifest as manifestlib, risk, routes, schedules, webhooks
from .schedules import More, Run
from .webhooks import FakeSender, Signed, Webhook  # noqa: F401 - re-exported: a test builds a message with `FakeSender` and changes it
from .errors import BlockedHost, ExtError, NeedsSignIn, RateLimited, Refused, SchemaError, Timeout, TryAgain, UnexpectedRequest
from .ai import ROUTE as AI_ROUTE, SCOPE as AI_SCOPE
from .fakeai import FakeAi
from .fakefiles import FakeFiles
from .faketransfer import FakeTransfer
from .transfer import ROUTE as TRANSFER_ROUTE
from .files import RENDER_ROUTE, ROUTE as FILES_ROUTE
from .fakemail import FakeMail
from .mail import ROUTE as MAIL_ROUTE
from .ext import VAULT_MAX_BYTES, Ctx, Extension, Log, State, TaskConnector, health_of, vault_path_ok
from .models import CalendarEntry, CalendarEvent, Decision, Event, Health, Item, Items, Link, Option, Task
from .protocol import _check, action_schemas
from .fakedevice import FakeDeviceService  # noqa: F401 - re-exported for the tests of a sign in with a code
from .fakeoauth import FakeOAuthService  # noqa: F401 - re-exported for the tests of a browser sign in
from .oauthbrowser import inject_hosts
from .signing import signed_request, test_keypair  # noqa: F401 - re-exported: the names testing.md gives

__all__ = ["FakeDeviceService", "FakeOAuthService", "FakeSender", "Harness", "Outcome", "ScheduleOutcome", "Signed", "SyncRig", "WebhookOutcome", "fixtures", "signed_request", "test_keypair", "UnexpectedRequest", "BlockedHost", "SchemaError"]
__test__ = False  # this module has no tests for pytest to collect
API_BASE = "https://texzel.test"  # the address of the fake Texzel server for ctx.api


@dataclass
class Outcome:
    ok: bool = True
    error: str | None = None  # try_again | rate_limited | needs_sign_in | refused | timeout
    message: str = ""


@dataclass
class ScheduleOutcome:
    """The result of `Harness.run_schedule`. `calls` is how many times the handler ran, `waits` the `after` of each `More`, and `stopped` is `calls` or `time` when the server
    would have ended the run at a limit."""

    ok: bool = True
    error: str | None = None
    message: str = ""
    calls: int = 0
    waits: list = field(default_factory=list)
    stopped: str = ""


@dataclass
class WebhookOutcome:
    """The result of `Harness.webhook`. `status` is what the sender is told: 200 for a message that the server took (also a second copy of one, and a handshake) and 404 for every
    refusal, whatever the reason. `reason` is only for your test (`signature`, `timestamp`, `method`, `content_type`, `too_big` or `handshake`): the real sender never sees it.
    `handled` is true when the handler ran, `reply` is the text of a handshake (nothing is stored then), and `webhook` is what the handler got."""

    ok: bool = True
    error: str | None = None
    message: str = ""
    status: int = 200
    accepted: bool = True
    handled: bool = False
    duplicate: bool = False
    reply: str | None = None
    reason: str = ""
    webhook: Webhook | None = None


def _when(value) -> datetime:
    d = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _outcome_of(err: Exception) -> Outcome:
    for cls, word in ((NeedsSignIn, "needs_sign_in"), (RateLimited, "rate_limited"), (Refused, "refused"), (Timeout, "timeout"), (TryAgain, "try_again")):
        if isinstance(err, cls):
            return Outcome(False, word, getattr(err, "message", "") or str(err))
    return Outcome(False, "try_again", str(err))  # any other exception counts as TryAgain


@dataclass
class Call:
    method: str
    url: str
    headers: dict
    content: bytes

    @property
    def json(self):
        return json.loads(self.content) if self.content else None


class _Route:
    def __init__(self, owner: "_Fake", method: str, url: str):
        self.owner, self.method, self.url = owner, method, url
        self.answers: list[httpx.Response] = []

    def respond(self, status: int = 200, json=None, text: str = "", headers: dict | None = None):  # noqa: A002 - the name testing.md gives
        kw: dict = {"headers": headers or {}}
        if json is not None:
            kw["json"] = json
        else:
            kw["content"] = text.encode()
        self.answers.append(httpx.Response(status, **kw))
        return self


class _Fake:
    """A table of fake answers: `get`, `post`, `put`, `patch` and `delete` make a route, and `respond` says what it gives."""

    def __init__(self, name: str, base: str = "") -> None:
        self.name, self.base = name, base  # `base` is what a path starts with: the fake server's address, for h.api
        self.routes: list[_Route] = []
        self.calls: list[Call] = []

    def _route(self, method: str, url: str) -> _Route:
        r = _Route(self, method, self.base + url if self.base and url.startswith("/") else url)
        self.routes.append(r)
        return r

    def get(self, url: str) -> _Route:
        return self._route("GET", url)

    def post(self, url: str) -> _Route:
        return self._route("POST", url)

    def put(self, url: str) -> _Route:
        return self._route("PUT", url)

    def patch(self, url: str) -> _Route:
        return self._route("PATCH", url)

    def delete(self, url: str) -> _Route:
        return self._route("DELETE", url)

    def match(self, request: httpx.Request) -> httpx.Response:
        full = str(request.url)
        base = full.split("?")[0]
        for r in reversed(self.routes):  # a later route for the same address wins until its answers are used up
            if r.method != request.method:
                continue
            if "?" in r.url:
                if full != r.url:
                    continue
            elif base != r.url:
                continue
            if not r.answers:
                continue
            ans = r.answers[0] if len(r.answers) == 1 else r.answers.pop(0)
            return ans
        raise UnexpectedRequest(f"No answer was set for {request.method} {full}. Add h.{self.name}.{request.method.lower()}({full.removeprefix(self.base)!r}).respond(...).")


class Harness:
    def __init__(self, ext: Extension, *, settings: dict | None = None, secrets: dict | None = None, state: dict | None = None,
                 connection: dict | None = None, now: str = "2026-11-27T09:00:00+00:00", manifest: dict | None = None, root: Path | None = None):
        self.ext = ext
        self.manifest = manifest or self._find_manifest(root)
        spec = self.manifest.get("settings") or {}
        self.settings = {k: v["default"] for k, v in spec.items() if "default" in v} | (settings or {})
        secrets = dict(secrets or {})
        self.sign_in = secrets.pop("auth", None)
        self.secrets = secrets
        self.connection = SimpleNamespace(**(connection or {"id": "default", "name": self.manifest.get("name", "")}))
        self.now = now
        self.http, self.api = _Fake("http"), _Fake("api", API_BASE)
        self.notices: list[tuple[str, str]] = []  # the notices of each handler that succeeded
        self.vault_files: dict[str, str] = {}  # the vault folder of the fake API: path to text. `vault_set = False` makes the API answer 409
        self.vault_set = True
        self.ai = FakeAi(self.manifest)  # the AI route of the server: no model is ever called
        self.files = FakeFiles(self.manifest)  # the file route of the server: nothing is written to a disk
        self.mail = FakeMail(self.manifest)  # the mail route of the server: no mail is ever sent
        self.transfer = FakeTransfer(self)  # the transfer routes of the server: no byte is sent
        self.last_idempotency_key = ""
        self._webhook_seen: set[str] = set()  # the messages that the fake server has taken, so a second copy is told apart
        self._state = State(state or {})
        self._logs: list[tuple[str, str]] = []
        self._seq = 0
        self.scopes = set((self.manifest.get("permissions") or {}).get("data") or [])
        if (self.manifest.get("permissions") or {}).get("ai"):
            self.scopes.add(AI_SCOPE)

    # ----- set up -----
    def fake_sign_in(self, token: str = "fake-sign-in-token") -> "Harness":
        """Pretend that the owner signed in (`auth.type` oauth2 or oauth2_device). The harness then adds `token` as the `auth.inject` header, and only for the hosts of `auth.inject`
        (over https), as the proxy does. The extension still never sees it: `h.http` calls show the header, `ctx` shows nothing."""
        self.sign_in = token
        return self

    @staticmethod
    def _find_manifest(root: Path | None) -> dict:
        for base in [root or Path.cwd(), *(root or Path.cwd()).parents]:
            if (base / manifestlib.FILE_NAME).is_file():
                return manifestlib.load(base)
        raise FileNotFoundError(f"Harness found no {manifestlib.FILE_NAME}. Run the tests from the project folder.")

    def _hosts(self) -> set[str]:
        out = set()
        for h in risk.hosts(self.manifest):
            if h.startswith("{settings."):
                val = self.settings.get(h[len("{settings."):-1], "")
                if val:
                    out.add((urlsplit(str(val)).hostname or "").lower())
            else:
                out.add(h.lower())
        return out

    def _client(self, fake: _Fake, kind: str) -> httpx.Client:
        def handler(request: httpx.Request) -> httpx.Response:
            host = (request.url.host or "").lower()
            if kind == "http":
                if host not in self._hosts() and not (self.manifest.get("permissions") or {}).get("network_any"):
                    raise BlockedHost(f"{host} is not in permissions.network. The egress proxy would refuse this request.")
                inj = (self.manifest.get("auth") or {}).get("inject") or {}
                inj_hosts = set()
                for named in inject_hosts(inj):
                    named = named.lower()
                    if named.startswith("{settings."):  # the host of a url setting that the owner typed
                        named = (urlsplit(str(self.settings.get(named[len("{settings."):-1], ""))).hostname or "").lower()
                    inj_hosts.add(named)
                if inj and self.sign_in is not None and host in inj_hosts and (request.url.scheme == "https" or not inj.get("hosts")):  # a list of hosts is a browser sign in: https only
                    secret = self.sign_in
                    fmt = inj["format"].replace("{secret}", str(secret)).replace("{basic}", __import__("base64").b64encode(str(secret).encode()).decode())
                    request.headers[inj["header"]] = fmt  # the harness acts as the proxy
            else:
                scope = routes.scope_for(request.method, request.url.path)
                if scope is None or (scope and scope not in self.scopes):
                    fake.calls.append(Call(request.method, str(request.url), dict(request.headers), request.content))
                    return httpx.Response(403, json={"error": "missing_scope", "needs": scope or "owner"})
                if request.url.path.startswith("/api/v1/vault/notes/"):
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self._vault_answer(request)
                if request.url.path == MAIL_ROUTE:
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self.mail.respond(request)
                if request.url.path == FILES_ROUTE:
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self.files.respond(request)
                if request.url.path == RENDER_ROUTE:
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self.files.respond_render(request)
                if request.url.path.startswith(TRANSFER_ROUTE + "/"):
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self.transfer.respond(request)
                if request.url.path == AI_ROUTE:
                    fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
                    return self.ai.respond(request)
            fake.calls.append(Call(request.method, str(request.url), {k.lower(): v for k, v in request.headers.items()}, request.content))
            return fake.match(request)

        return httpx.Client(transport=httpx.MockTransport(handler), base_url=API_BASE if kind == "api" else "")

    def _vault_answer(self, request: httpx.Request) -> httpx.Response:
        """The vault routes of the server, on `self.vault_files`: the same path rules, 5 MB limit and answers (409 when no vault folder is set)."""
        from urllib.parse import unquote
        path = unquote(request.url.path[len("/api/v1/vault/notes/"):])
        if not self.vault_set:
            return httpx.Response(409, json={"error": "no_vault"})
        if not vault_path_ok(path):
            return httpx.Response(422, json={"error": "bad_path"})
        if request.method == "GET":
            return httpx.Response(200, json={"path": path, "text": self.vault_files[path]}) if path in self.vault_files else httpx.Response(404, json={"error": "not_found"})
        if request.method == "PUT":
            text = json.loads(request.content or b"{}").get("text")
            if not isinstance(text, str) or len(text.encode()) > VAULT_MAX_BYTES:
                return httpx.Response(422 if not isinstance(text, str) else 413, json={"error": "bad_text"})
            self.vault_files[path] = text
            return httpx.Response(200, json={"path": path})
        if self.vault_files.pop(path, None) is None:
            return httpx.Response(404, json={"error": "not_found"})
        return httpx.Response(200, json={"path": path})

    def _ctx(self, key: str = "") -> Ctx:
        self._seq += 1
        self.last_idempotency_key = key or f"test:{self._seq}"
        ctx = Ctx(settings=dict(self.settings), secrets=dict(self.secrets), state=State(self._state.data), http=self._client(self.http, "http"), api=self._client(self.api, "api"),
                  log=Log(), idempotency_key=self.last_idempotency_key, connection=self.connection,
                  extension=SimpleNamespace(id=self.manifest["id"], version=self.manifest["version"]),
                  server=SimpleNamespace(url="https://texzel.test", host="texzel.test", version="0.2.0"))
        ctx.notices_allowed = bool((self.manifest.get("permissions") or {}).get("notices"))
        return ctx

    def _commit(self, ctx: Ctx, ok: bool) -> None:
        self._logs.extend(ctx.log.lines)
        if ok:
            self.notices.extend(ctx.notices)
        if ok and ctx.state.dirty:
            self._state = State(ctx.state.data)

    # ----- views -----
    @property
    def state(self) -> dict:
        return dict(self._state.data)

    @property
    def logs(self) -> list[tuple[str, str]]:
        return list(self._logs)

    # ----- events -----
    def event(self, type: str, fixture: str | None = None, payload: dict | None = None) -> Event:  # noqa: A002
        base = fixtures.load(type, fixture or "default")
        if payload is not None:
            base = {**base, "payload": payload}
        return Event.from_dict(base)

    def fire(self, type: str, fixture: str | None = None, payload: dict | None = None) -> Outcome:  # noqa: A002
        ev = self.event(type, fixture, payload)
        if payload is None:  # a sample event is cut as the server would cut it. A payload that the test passes is sent as written
            cut = eventscope.cut_event(ev.to_dict(), self.scopes, ev.payload.get("extension"))
            if cut is None:
                return Outcome(False, "not_sent", f"Texzel would not send {ev.type} to this extension: it has no scope for it.")
            ev = Event.from_dict(cut)
        fn = self.ext.handler_for(ev.type)
        if fn is None:
            return Outcome(False, "refused", f"The extension has no handler for {ev.type}.")
        ctx = self._ctx(ev.id)
        try:
            fn(ctx, ev)
        except Exception as e:  # noqa: BLE001
            if isinstance(e, (UnexpectedRequest, BlockedHost, SchemaError)):
                self._commit(ctx, False)
                raise
            self._commit(ctx, False)
            return _outcome_of(e)
        self._commit(ctx, True)
        return Outcome()

    def fire_twice(self, type: str, fixture: str | None = None, payload: dict | None = None) -> tuple[Outcome, Outcome]:  # noqa: A002
        return self.fire(type, fixture, payload), self.fire(type, fixture, payload)

    # ----- schedules -----
    def run_schedule(self, name: str, scheduled_for: str | datetime | None = None, *, catch_up: bool = False, manual: bool = False) -> "ScheduleOutcome":
        """Run the handler of a schedule as the server does: the first call, then a call after each `More`, with the saved state, until it returns something else, fails, or passes
        a limit (200 calls, or 6 hours from the first call to the last). No real waiting: the `after` seconds are added up. A failed call ends the run."""
        fn = self.ext.schedule_handlers.get(name)
        if fn is None:
            return ScheduleOutcome(False, "refused", f"The extension has no handler for the schedule {name}.")
        when = _when(scheduled_for or self.now)
        res, elapsed = ScheduleOutcome(), 0
        while True:
            res.calls += 1
            ctx = self._ctx(f"schedule:{name}:{when.isoformat()}:{res.calls}")
            try:
                got = fn(ctx, Run(name, when, catch_up, manual, res.calls))
            except Exception as e:  # noqa: BLE001
                if isinstance(e, (UnexpectedRequest, BlockedHost, SchemaError)):
                    self._commit(ctx, False)
                    raise
                self._commit(ctx, False)
                o = _outcome_of(e)
                res.ok, res.error, res.message = False, o.error, o.message
                return res
            self._commit(ctx, True)
            if not isinstance(got, More):
                return res
            res.waits.append(got.after)
            elapsed += got.after
            if res.calls >= schedules.MAX_CALLS:
                res.stopped = "calls"
                return res
            if elapsed > schedules.MAX_RUN_SECONDS:
                res.stopped = "time"
                return res

    def due_times(self, name: str, start: str | datetime, end: str | datetime, tz: str = "UTC") -> list[datetime]:
        """The times that the schedule is due after `start`, up to `end`, in the time zone `tz` (the owner's). It reads the cron text of the manifest."""
        return schedules.due_between(self.manifest["schedules"][name]["cron"], tz, _when(start), _when(end))

    def run_due(self, name: str, start: str | datetime, end: str | datetime, tz: str = "UTC") -> list["ScheduleOutcome"]:
        """Run the handler once for each due time between `start` and `end`, as the server does with a clock that runs on."""
        return [self.run_schedule(name, t) for t in self.due_times(name, start, end, tz)]

    # ----- incoming webhooks -----
    def fake_sender(self, name: str) -> FakeSender:
        """A sender for the webhook `name`: it signs a message as the service of `verify.type` does, with the secret that you gave the harness (`secrets={...}`)."""
        return FakeSender(self._webhook_spec(name), self._webhook_secret(name), _when(self.now).timestamp())

    def _webhook_spec(self, name: str) -> dict:
        spec = (self.manifest.get("webhooks") or {}).get(name)
        if not isinstance(spec, dict):
            raise KeyError(f"The manifest has no webhook {name}.")
        return spec

    def _webhook_secret(self, name: str) -> str:
        setting = (self._webhook_spec(name).get("verify") or {}).get("secret", "")
        secret = self.secrets.get(setting)
        if not secret:
            raise ValueError(f"Give the harness the secret of the webhook {name}: Harness(ext, secrets={{{setting!r}: 'a test secret'}}).")
        return str(secret)

    def webhook(self, name: str, body=b"{}", *, signature: str = "right", at: str | datetime | None = None, delivery_id: str | None = None, content_type: str | None = None,
                headers: dict | None = None, method: str = "POST", message: Signed | None = None) -> WebhookOutcome:
        """Send one message to the webhook `name` as a sender would, and run what the server runs before the handler: the method, the content type, the size, the check, the time and the
        replay. A message that passes goes to the handler of `@ext.webhook(name)`. A refusal is 404 whatever the reason, and the handler does not run.

        `body` is bytes, text, or a dict or list (sent as JSON). `signature` is `right`, `wrong` (one byte of the signature is changed) or `none` (no signature or token at all). `at` is the time
        in the message (a test of an old message), `delivery_id` fills the delivery id header, and `headers` adds headers. `message` is a `Signed` from `h.fake_sender(name)`, for a message that
        you changed after it was signed (a replay, a larger body). The same signed message sent twice is taken once: the second answer is 200 with `duplicate=True`."""
        spec, secret = self._webhook_spec(name), self._webhook_secret(name)
        now = _when(self.now).timestamp()
        if message is None:
            sender = FakeSender(spec, secret, now)
            at_s = _when(at).timestamp() if at is not None else now
            if signature == "none":
                raw, ctype = sender._body(body)  # noqa: SLF001
                message = Signed({"content-type": content_type or ctype}, raw)
            else:
                message = sender.sign(body, at=at_s, delivery_id=delivery_id, content_type=content_type, wrong=signature == "wrong")
        sent = {k.lower(): str(v) for k, v in {**message.headers, **(headers or {})}.items()}
        verdict = webhooks.check(spec, secret, method=message.method if method == "POST" else method, headers=sent, body=message.body, query=message.query, now=now)
        if not verdict.ok:
            return WebhookOutcome(False, "refused", "The server answers 404 and keeps nothing.", 404, False, reason=verdict.reason)
        if verdict.reply is not None:
            return WebhookOutcome(True, status=200, reply=verdict.reply, accepted=True)
        if any(k in self._webhook_seen for k in verdict.keys):
            return WebhookOutcome(True, status=200, duplicate=True)
        self._webhook_seen.update(verdict.keys)
        hook = Webhook(name, message.body, verdict.content_type, webhooks.pass_headers(spec, sent), datetime.fromtimestamp(now, timezone.utc), verdict.delivery_id)
        fn = self.ext.webhook_handlers.get(name)
        if fn is None:
            return WebhookOutcome(False, "refused", f"The extension has no handler for the webhook {name}.", 200, True, webhook=hook)
        ctx = self._ctx(f"webhook:{name}:{hook.delivery_id}")
        try:
            fn(ctx, hook)
        except Exception as e:  # noqa: BLE001
            if isinstance(e, (UnexpectedRequest, BlockedHost, SchemaError)):
                self._commit(ctx, False)
                raise
            self._commit(ctx, False)
            o = _outcome_of(e)
            return WebhookOutcome(False, o.error, o.message, 200, True, True, webhook=hook)
        self._commit(ctx, True)
        return WebhookOutcome(True, status=200, handled=True, webhook=hook)

    # ----- actions, options, test, hooks -----
    def action(self, action_id: str, inputs: dict, from_ai: bool = False):
        fn = self.ext.action_handlers[action_id]
        in_schema, out_schema = action_schemas(self.manifest, action_id)
        _check(in_schema, inputs, f"The inputs of {action_id} do not match its schema")
        ctx = self._ctx()
        ctx.from_ai = from_ai
        ctx.run = SimpleNamespace(id=1, workflow_id="test", step=action_id)
        try:
            out = fn(ctx, inputs) or {}
        except Exception:
            self._commit(ctx, False)
            raise
        _check(out_schema, out, f"The answer of {action_id} does not match its output")
        self._commit(ctx, True)
        return out

    def options(self, setting: str) -> list[Option]:
        ctx = self._ctx()
        got = self.ext.option_handlers[setting](ctx)
        self._commit(ctx, True)
        return [o if isinstance(o, Option) else Option(**o) for o in got]

    def test(self) -> Health:
        ctx = self._ctx()
        if self.ext.test_handler is None:
            return Health.ok()
        try:
            got = self.ext.test_handler(ctx)
        except Exception as e:  # noqa: BLE001
            if isinstance(e, (UnexpectedRequest, BlockedHost)):
                raise
            self._commit(ctx, False)
            return health_of(e)
        self._commit(ctx, True)
        return got if isinstance(got, Health) else Health.ok()

    def before(self, point: str, payload: dict) -> Decision:
        import time
        hook = next((h for h in self.manifest.get("hooks") or [] if h.get("point") == point), {})
        budget = int(hook.get("budget_ms", 300))
        fields = set(hook.get("fields") or [])
        ctx = self._ctx()
        ctx.http = None  # ctx.http is closed during a hook (G4)
        t0 = time.perf_counter()
        got = self.ext.hook_handlers[point](ctx, json.loads(json.dumps(payload)))
        took = (time.perf_counter() - t0) * 1000
        assert took <= budget, f"The hook took {took:.0f} ms. Its budget is {budget} ms."
        got = got if isinstance(got, Decision) else Decision.allow()
        bad = set(got.patch) - fields
        assert not bad, f"The hook changed {sorted(bad)}, which fields does not name."
        return got

    # ----- connectors -----
    @staticmethod
    def task(text: str = "", due: str = "", done: bool = False, notes: str = "") -> Task:
        return Task(title=text, due=due, done=done, notes=notes, id=1)

    def _call(self, name: str, *args, link: Link | None = None, key: str = ""):
        ctx = self._ctx(key)
        ctx.link = link
        try:
            got = getattr(self.ext, name)(ctx, *args)
        except Exception:
            self._commit(ctx, False)
            raise
        self._commit(ctx, True)
        return got

    def create(self, task: Task) -> Item:
        return self._call("create", task, key=f"{self.connection.id}:{task.id}")

    def update(self, item_id: str, task: Task, link: Link | None = None) -> Item:
        return self._call("update", item_id, task, link=link or Link(item_id=item_id))

    def delete(self, item_id: str, link: Link | None = None) -> None:
        return self._call("delete", item_id, link=link or Link(item_id=item_id))

    def list_items(self) -> Items | None:
        return self._call("list_items")

    def list_events(self, start: str = "2026-11-20T00:00:00+00:00", end: str = "2026-12-04T00:00:00+00:00") -> list[CalendarEvent]:
        return self._call("list_events", start, end)

    def create_event(self, entry: CalendarEntry | None = None, **kw) -> CalendarEvent:
        """A calendar entry for a memo or a step. The harness gives the entry a `key`, the same on each try of the same call, as Texzel does."""
        entry = entry or CalendarEntry(**{"summary": "Call Priya", "start": "2026-12-01T09:00:00+00:00", **kw})
        return self._call("create_event", entry, key=entry.key or f"entry:{entry.summary}")

    def delete_event(self, event_id: str) -> None:
        return self._call("delete_event", event_id)


class SyncRig:
    """The rules of connectors.md for one task connector, written from that page (not copied from the server, which is AGPL)."""

    def __init__(self, harness: Harness):
        self.h = harness
        self.tasks: dict[int, Task] = {}
        self.links: dict[int, dict] = {}  # task id -> {item_id, version, done, origin, snapshot}
        self.remote: dict[str, Item] = {}
        self._remote_done: set[str] = set()
        self.writes_after_poll = 0
        self.activity: list[str] = []
        self._next = 1

    def confirm_task(self, text: str, due: str = "") -> int:
        t = Task(title=text, due=due, id=self._next)
        self.tasks[t.id] = t
        self._next += 1
        return t.id

    def task(self, tid: int) -> Task:
        return self.tasks[tid]

    @staticmethod
    def _snap(item: Item | Task) -> str:
        title = getattr(item, "title", "")
        return item.version or hashlib.sha1(f"{title}|{item.due}|{bool(item.done)}".encode()).hexdigest() if isinstance(item, Item) else hashlib.sha1(f"{title}|{item.due}|{bool(item.done)}".encode()).hexdigest()

    def deliver(self) -> None:
        """Each confirmed task with no link is sent once. A second delivery finds the link, so it makes nothing."""
        for tid, t in self.tasks.items():
            if tid in self.links:
                continue
            item = self.h.create(t)
            self.remote[item.id] = item
            self.links[tid] = {"item_id": item.id, "version": item.version, "done": item.done, "origin": "local", "snap": self._snap(item)}

    def remote_done(self, tid: int) -> None:
        self._remote_done.add(self.links[tid]["item_id"])

    def poll(self) -> None:
        self.writes_after_poll = 0
        try:
            got = self.h.list_items()
        except UnexpectedRequest:
            got = Items([Item(**{**i.to_dict(), "done": i.done or i.id in self._remote_done}) for i in self.remote.values()], complete=True)
        if got is None:
            return
        by_item = {l["item_id"]: tid for tid, l in self.links.items()}
        for item in got.items:
            if item.id in self._remote_done:
                item = Item(**{**item.to_dict(), "done": True})
            tid = by_item.get(item.id)
            if tid is None:
                if not item.deleted:
                    t = Task(title=item.title, due=item.due, done=item.done, id=self._next)
                    self.tasks[t.id] = t
                    self.links[t.id] = {"item_id": item.id, "version": item.version, "done": item.done, "origin": "remote", "snap": self._snap(item)}
                    self._next += 1
                continue
            link = self.links[tid]
            if item.deleted:
                del self.links[tid]  # the link goes, the task stays
                self.activity.append(f"Removed from {self.h.manifest['name']}")
                continue
            if self._snap(item) == link["snap"]:
                continue  # our own write coming back: no echo
            t = self.tasks[tid]
            if item.done != link["done"]:
                t.done = item.done  # one side changed done: that side wins
            if item.title != t.title and t.title != link.get("title", t.title):
                self.activity.append(f"Kept the Texzel text. {self.h.manifest['name']} had: {item.title}")
            link.update(done=item.done, version=item.version, snap=self._snap(item))
        if got.complete:
            seen = {i.id for i in got.items}
            for tid, l in list(self.links.items()):
                if l["item_id"] not in seen:
                    del self.links[tid]
                    self.activity.append(f"Removed from {self.h.manifest['name']}")
