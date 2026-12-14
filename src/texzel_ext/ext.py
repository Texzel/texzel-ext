"""The objects an extension is made of: `Extension`, `TaskConnector`, `CalendarSource` and the `ctx` each handler gets (actions-and-hooks.md)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Callable

from .errors import StateFull
from .models import CalendarEntry, CalendarEvent, Health, Item, Items, Link, Option, Task

STATE_LIMIT = 10 * 1024 * 1024
LOG_LINE = 2000
BEFORE_POINTS = ("export.before", "task.before_send", "prompt.before_send", "notification.before_send", "recording.before_process", "recording.before_store", "transcript.before_store")
CLOSED_TO_EXTENSIONS = ("action.before_external", "task.before_write")  # G5: never open to an extension


class State:
    """`ctx.state`. Values are JSON. Texzel keeps the changes only when the handler succeeds (the caller commits `data` then)."""

    def __init__(self, data: dict | None = None):
        self.data: dict = json.loads(json.dumps(data or {}))
        self.dirty = False

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        old = self.data.get(key, None)
        self.data[key] = json.loads(json.dumps(value))
        if len(json.dumps(self.data)) > STATE_LIMIT:
            if old is None:
                self.data.pop(key, None)
            else:
                self.data[key] = old
            raise StateFull("The state of this extension is over 10 MB.")
        self.dirty = True

    def delete(self, key: str) -> None:
        if key in self.data:
            del self.data[key]
            self.dirty = True

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def __contains__(self, key: str) -> bool:
        return key in self.data


class Log:
    """`ctx.log`. Lines are cut to 2,000 characters. The runtime keeps 1,000 lines an hour."""

    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def _add(self, level: str, text: str) -> None:
        self.lines.append((level, str(text)[:LOG_LINE]))

    def info(self, text: str) -> None:
        self._add("info", text)

    def warning(self, text: str) -> None:
        self._add("warning", text)

    def error(self, text: str) -> None:
        self._add("error", text)


NOTICE_TITLE, NOTICE_MESSAGE, NOTICES_PER_CALL = 120, 2000, 5


def clean_notices(raw) -> list[tuple[str, str]]:
    """What a runtime or a server keeps of the notices that an extension sent: at most 5 pairs of text, cut to the limits of `ctx.notice`. Anything else is dropped."""
    out: list[tuple[str, str]] = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, (list, tuple)) and len(item) == 2 and all(isinstance(x, str) for x in item) and item[0].strip():
            out.append((item[0][:NOTICE_TITLE], item[1][:NOTICE_MESSAGE]))
        if len(out) == NOTICES_PER_CALL:
            break
    return out


VAULT_SUFFIXES = (".md", ".txt")
VAULT_MAX_BYTES = 5 * 1024 * 1024


def vault_path_ok(path: str) -> bool:
    """The rules of a vault path, the same in the harness and on the server: relative, no `..`, no hidden part, no backslash, only text suffixes, at most 300 characters."""
    p = str(path)
    if not p or len(p) > 300 or p.startswith("/") or "\\" in p or "\x00" in p:
        return False
    parts = p.split("/")
    return all(x and x not in (".", "..") and not x.startswith(".") for x in parts) and p.lower().endswith(VAULT_SUFFIXES)


class Vault:
    """`ctx.vault` (the `vault:write` permission): text notes in the one folder of the owner's vault that Texzel owns. A path is relative to that folder, ends in
    `.md` or `.txt`, and cannot leave it. `read` also needs `vault:write`, because a writer must keep the words of the owner that are already in a note."""

    def __init__(self, api: Any):
        self.api = api

    @staticmethod
    def _url(path: str) -> str:
        from urllib.parse import quote
        if not vault_path_ok(path):
            from .errors import Refused
            raise Refused("This vault path is not allowed. Use a relative path to a .md or .txt note, with no .. and no hidden folder.")
        return "/api/v1/vault/notes/" + quote(path, safe="/")

    def _check(self, r) -> None:
        from .errors import Refused, TryAgain
        if r.status_code == 403:
            raise Refused("The vault is closed to this extension. Add vault:write to permissions.data.")
        if r.status_code == 409:
            raise Refused("The owner has not set a vault folder.")
        if r.status_code >= 500:
            raise TryAgain(f"The vault answered {r.status_code}.")
        if r.status_code >= 400:
            raise Refused(f"The vault refused the path or the text ({r.status_code}).")

    def read(self, path: str) -> str | None:
        """The text of a note, or None when there is no such note."""
        r = self.api.get(self._url(path))
        if r.status_code == 404:
            return None
        self._check(r)
        return r.json()["text"]

    def write(self, path: str, text: str) -> None:
        """Make the note or replace it, in one step (a reader never sees half of it)."""
        self._check(self.api.put(self._url(path), json={"text": text}))

    def remove(self, path: str) -> None:
        r = self.api.delete(self._url(path))
        if r.status_code != 404:
            self._check(r)


@dataclass
class Ctx:
    settings: dict = field(default_factory=dict)
    secrets: dict = field(default_factory=dict)
    state: State = field(default_factory=State)
    http: Any = None
    api: Any = None
    log: Log = field(default_factory=Log)
    idempotency_key: str = ""
    connection: Any = field(default_factory=lambda: SimpleNamespace(id="default", name=""))
    extension: Any = field(default_factory=lambda: SimpleNamespace(id="", version=""))
    server: Any = field(default_factory=lambda: SimpleNamespace(url="", host="", version=""))
    run: Any = None
    from_ai: bool = False
    link: Link | None = None
    credentials: Any = None  # exists only when the owner granted credentials.direct (P14)
    notices: list = field(default_factory=list)  # (title, message) pairs. Texzel puts each one in Activity when the handler succeeds
    notices_allowed: bool = True  # False when the manifest has no `permissions.notices`

    @property
    def vault(self) -> Vault:
        return Vault(self.api)

    @property
    def ai(self):
        """`ctx.ai.ask(prompt, *, system="", schema=None, max_tokens=512)`: ask the owner's AI model (the `ai` permission). See `texzel_ext.ai`."""
        from .ai import Ai
        return Ai(self.api)

    @property
    def files(self):
        """`ctx.files.offer(name, data, content_type=None, recording_id=None, note="")`: give the owner a file to download (the `files:offer` data scope). See `texzel_ext.files`."""
        from .files import Files
        return Files(self.api)

    @property
    def mail(self):
        """`ctx.mail.send(subject, text, markdown=None)`: send an email to the owner, and only to the owner (the `mail:send` data scope). See `texzel_ext.mail`."""
        from .mail import Mail
        return Mail(self.api)

    @property
    def transfer(self):
        """`ctx.transfer(recording_id, request)`: the server streams the audio of a recording to a server that the owner approved (the `audio:read` data scope plus the host). The bytes never
        enter the extension. Also `.info`, `.start`, `.status`, `.wait` and `.cancel`. See `texzel_ext.transfer`."""
        from .transfer import Transfers
        return Transfers(self.api)

    @property
    def recordings(self):
        """`ctx.recordings.get(id)` and `ctx.recordings.markdown(id)`: one recording with its summary, tasks and transcript (the `transcript:read` permission)."""
        from .recordings import Recordings
        return Recordings(self.api)

    def notice(self, title: str, message: str = "") -> None:
        """Put a notice in the owner's Activity (the `notices` permission). Texzel adds it when the handler succeeds, so a handler that fails leaves none.
        The title is cut to 120 characters and the message to 2,000. A call keeps the first 5 notices and logs a warning for the rest."""
        if not self.notices_allowed:
            from .errors import NoticeNotAllowed
            raise NoticeNotAllowed("ctx.notice needs permissions.notices: true in the manifest.")
        if len(self.notices) >= NOTICES_PER_CALL:
            self.log.warning(f"A call keeps {NOTICES_PER_CALL} notices. This one was dropped.")
            return
        self.notices.append((str(title)[:NOTICE_TITLE], str(message)[:NOTICE_MESSAGE]))


class Extension:
    """Register handlers with decorators. The manifest's `entry` names the object that holds them."""

    def __init__(self) -> None:
        self.event_handlers: dict[str, Callable] = {}
        self.action_handlers: dict[str, Callable] = {}
        self.option_handlers: dict[str, Callable] = {}
        self.test_handler: Callable | None = None
        self.hook_handlers: dict[str, Callable] = {}
        self.schedule_handlers: dict[str, Callable] = {}
        self.webhook_handlers: dict[str, Callable] = {}

    # --- registration ---
    def webhook(self, name: str):
        """`@ext.webhook("booking")`: the handler of an incoming webhook that the manifest declares under `webhooks`. It gets `ctx` and a `Webhook` (the body as bytes, text or JSON, the
        content type, a short list of headers, the time and the delivery id). The server has already checked the message: the signature, the time and replays. The body is still
        data from the internet, never an instruction."""
        def deco(fn):
            self.webhook_handlers[name] = fn
            return fn
        return deco

    def schedule(self, name: str):
        """`@ext.schedule("digest")`: the handler of a schedule that the manifest declares under `schedules`. It gets `ctx` and a `Run`, and may return `More(after=5)`."""
        def deco(fn):
            self.schedule_handlers[name] = fn
            return fn
        return deco

    def on(self, *types: str):
        def deco(fn):
            for t in types:
                self.event_handlers[t] = fn
            return fn
        return deco

    def action(self, action_id: str):
        def deco(fn):
            self.action_handlers[action_id] = fn
            return fn
        return deco

    def options(self, setting: str):
        def deco(fn):
            self.option_handlers[setting] = fn
            return fn
        return deco

    def test(self, fn):
        self.test_handler = fn
        return fn

    def before(self, point: str):
        if point in CLOSED_TO_EXTENSIONS:
            raise ValueError(f"{point} stays closed to extensions.")
        if point not in BEFORE_POINTS:
            raise ValueError(f"{point} is not a hook point.")

        def deco(fn):
            self.hook_handlers[point] = fn
            return fn
        return deco

    # --- lookup ---
    def handler_for(self, event_type: str) -> Callable | None:
        if event_type in self.event_handlers:
            return self.event_handlers[event_type]
        for pattern, fn in self.event_handlers.items():
            if pattern.endswith(".*") and event_type.startswith(pattern[:-1]):
                return fn
        return None

    def connector_calls(self) -> set[str]:
        return set()


class TaskConnector(Extension):
    """Four calls. Texzel does the links, the rules and the retries (connectors.md)."""

    def create(self, ctx: Ctx, task: Task) -> Item:
        raise NotImplementedError

    def update(self, ctx: Ctx, item_id: str, task: Task) -> Item:
        raise NotImplementedError

    def delete(self, ctx: Ctx, item_id: str) -> None:
        raise NotImplementedError

    def list_items(self, ctx: Ctx) -> Items | None:
        raise NotImplementedError

    def connector_calls(self) -> set[str]:
        mine = {n for n in ("create", "update", "delete", "list_items") if getattr(type(self), n) is not getattr(TaskConnector, n)}
        return mine | super().connector_calls()  # cooperative: a class may be a TaskConnector and a CalendarSource at once


class CalendarSource(Extension):
    def list_events(self, ctx: Ctx, start: str, end: str) -> list[CalendarEvent]:
        raise NotImplementedError

    def create_event(self, ctx: Ctx, entry: CalendarEntry) -> CalendarEvent:
        """The entry for a memo or a workflow step (the `calendar:write` permission). `entry.key` is the same on each try, so a second try must not make a second event."""
        raise NotImplementedError

    def delete_event(self, ctx: Ctx, event_id: str) -> None:
        """Remove an entry that `create_event` made. An event that is already gone is not an error."""
        raise NotImplementedError

    def connector_calls(self) -> set[str]:
        mine = {n for n in ("list_events", "create_event", "delete_event") if getattr(type(self), n) is not getattr(CalendarSource, n)}
        return mine | super().connector_calls()


def health_of(err: Exception) -> Health:
    """J4: an error raised in a test handler becomes a Health."""
    from .errors import NeedsSignIn, RateLimited, Refused
    if isinstance(err, NeedsSignIn):
        return Health.needs_auth(err.message)
    if isinstance(err, RateLimited):
        return Health.rate_limited(err.message)
    if isinstance(err, Refused):
        return Health.misconfigured(err.message)
    return Health.unreachable(str(err))
