"""`texzel ext new`: the files of a new project (cli.md, quickstart.md, build contract K3 and L2)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import fixtures

LICENSE_NOTE = "Apache License 2.0. The full text is at https://www.apache.org/licenses/LICENSE-2.0.txt\n"

AGENTS = """# Texzel extension: rules for a coding agent

This folder is a Texzel extension. Build it with the loop and the rules below. Do not edit a file outside this folder.

## The loop

1. Read `texzel-extension.yaml` (the manifest). Its schema is `texzel ext schema manifest`.
2. List the events you need: `texzel ext events`. Read one payload: `texzel ext events <type> --schema`. Read a sample: `texzel ext events <type> --fixtures`.
3. Write the code in `src/`. Write one test for each handler in `tests/`, with `texzel_ext.testing.Harness`.
4. Run `texzel ext validate --json`. Fix each error. Each error has a code, a path and a fix.
5. Run `texzel ext test --json`. Fix each failure.
6. Stop when both pass. Do not change the tests to make them pass.

The same tools are in the development MCP server: `texzel ext mcp`.

## The rules

* Name every host your code connects to in `permissions.network`. Use exact host names.
* Never keep a secret in code, state, a log or an event. The sign in goes in `auth`, and the egress proxy adds it. Use `ctx.http` for every outside request.
* A repeated event must give the same result. Send `event.id` or `ctx.idempotency_key` to the outside service.
* Ask for the fewest permissions. Each scope in `permissions.data` opens only its routes. Use `ctx.api` for the Texzel API.
* Raise `TryAgain`, `RateLimited`, `NeedsSignIn` or `Refused` to say what went wrong. Say in the message what the owner should do. `texzel_ext.web.call(ctx, method, url, ...)` does this for each answer of a service, and `texzel_ext.web.pages` reads a list that comes in pages.
* Do not set `risk`. Texzel computes it.
* Write plain English in every message the owner reads. One instruction in each sentence. No dashes as punctuation.

## Where things are

* Manifest rules: https://texzel.com/docs/extensions/manifest
* Event reference: `texzel ext events`
* Test harness: https://texzel.com/docs/extensions/testing
"""

SKILL = """---
name: texzel-extension
description: Build, test and package a Texzel extension in this folder. Use when the task is to write or change a Texzel extension, its manifest, its handlers or its tests.
---

# Texzel extension

Follow `AGENTS.md` in the project root. In short:

1. `texzel ext validate --json` after each change to the manifest or the code.
2. `texzel ext test --json` before you say you are done.
3. Name every host in `permissions.network`. Never keep a secret. Make repeated events give the same result.
4. Use `texzel ext events` and `texzel ext schema manifest` to look up what exists. Do not guess an event type or a field.
5. The development MCP server (`texzel ext mcp`) gives the same checks as tools.
"""

PYPROJECT = """[project]
name = "@@PKG@@"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["texzel-ext"]
license = "Apache-2.0"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/@@PKG@@"]

[tool.pytest.ini_options]
pythonpath = ["src"]
"""

RELEASE_WORKFLOW = """name: release
on:
  push:
    tags: ["v*"]
jobs:
  package:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install texzel-ext
      - run: texzel ext package
      - uses: actions/upload-artifact@v4
        with: {name: package, path: dist/}
"""

MANIFEST_CODE = """# texzel-extension.yaml
schema: 1
id: @@ID@@
name: @@TITLE@@
version: 0.1.0
summary: Says what @@TITLE@@ does in one sentence.
kind: code
texzel: ">=0.2"
author: {name: Your name}
licence: Apache-2.0
source: https://example.com/your/repository
entry: @@PKG@@:ext
@@EVENTS@@
permissions:
  data: @@DATA@@
"""

CODE_PLAIN = '''"""@@TITLE@@ for Texzel."""

from texzel_ext import Extension, Health

ext = Extension()


@@HANDLERS@@@ext.test
def check(ctx) -> Health:
    return Health.ok()
'''

HANDLER = '''@ext.on("@@EVENT@@")
def @@FUNCTION@@(ctx, event) -> None:
    ctx.log.info(f"Saw {event.payload.get('title') or event.type}.")


'''

TEST_PLAIN = '''from texzel_ext.testing import Harness

from @@PKG@@ import ext

EVENTS = @@SAMPLES@@


def test_each_handler_runs_and_a_second_delivery_changes_nothing():
    h = Harness(ext)
    for event_type in EVENTS:
        first, second = h.fire_twice(event_type)
        assert first.ok and second.ok, event_type


def test_the_test_button_is_ok():
    assert Harness(ext).test().state == "ok"
'''

MANIFEST_TASKS = """# texzel-extension.yaml
schema: 1
id: @@ID@@
name: @@TITLE@@
version: 0.1.0
summary: Sends your confirmed tasks to @@TITLE@@, and marks them done when you finish them there.
kind: code
texzel: ">=0.2"
author: {name: Your name}
licence: Apache-2.0
source: https://example.com/your/repository
entry: @@PKG@@:ext
connector:
  does: Tasks both ways
  sync: [tasks]
settings:
  list:
    type: string
    title: List
    help: The list that gets your tasks.
    required: true
auth:
  type: api_key
  label: API key
  help: Where the owner finds the key.
  inject: {host: api.example.com, header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com]
"""

CODE_TASKS = '''"""@@TITLE@@ for Texzel: confirmed tasks go out, and tasks finished there come back as done."""

from texzel_ext import Health, Item, Items, TaskConnector, web

API = "https://api.example.com/v1"


def item_of(todo: dict) -> Item:
    return Item(id=todo["id"], title=todo["title"], due=todo.get("due") or "", done=bool(todo.get("done")), updated=todo.get("updated_at", ""), deleted=bool(todo.get("deleted")))


class Service(TaskConnector):
    def call(self, ctx, method: str, path: str, **kwargs) -> dict:
        """One request. A refused key, a slow down, a server error and a refusal become the errors that tell Texzel what to do."""
        return web.call(ctx, method, API + path, **kwargs)

    def create(self, ctx, task) -> Item:
        body = {"title": task.title, "due": task.due or None, "client_key": ctx.idempotency_key}
        return item_of(self.call(ctx, "POST", f"/lists/{ctx.settings['list']}/items", json=body))

    def update(self, ctx, item_id: str, task) -> Item:
        return item_of(self.call(ctx, "PATCH", f"/items/{item_id}", json={"title": task.title, "due": task.due or None, "done": task.done}))

    def delete(self, ctx, item_id: str) -> None:
        self.call(ctx, "DELETE", f"/items/{item_id}")

    def list_items(self, ctx) -> Items:
        got = self.call(ctx, "GET", f"/lists/{ctx.settings['list']}/items")
        return Items([item_of(t) for t in got["items"]], complete=True)


ext = Service()


@ext.test
def check(ctx) -> Health:
    ext.call(ctx, "GET", "/lists")
    return Health.ok()
'''

TEST_TASKS = '''from texzel_ext.testing import Harness

from @@PKG@@ import ext


def harness() -> Harness:
    return Harness(ext, settings={"list": "inbox"}, secrets={"auth": "test-key"})


def test_a_confirmed_task_becomes_one_item():
    h = harness()
    h.http.post("https://api.example.com/v1/lists/inbox/items").respond(201, json={"id": "i1", "title": "Call Priya"})
    item = h.create(h.task(text="Call Priya"))
    assert item.id == "i1"
    assert h.http.calls[0].json["client_key"] == h.last_idempotency_key
    assert h.http.calls[0].headers["authorization"] == "Bearer test-key"


def test_a_refused_key_means_needs_sign_in():
    h = harness()
    h.http.get("https://api.example.com/v1/lists").respond(401)
    assert h.test().state == "needs_auth"
'''

MANIFEST_CALENDAR = """# texzel-extension.yaml
schema: 1
id: @@ID@@
name: @@TITLE@@
version: 0.1.0
summary: Shows your @@TITLE@@ calendar events to Texzel, so it can use them for titles, speaker names and memos.
kind: code
texzel: ">=0.2"
author: {name: Your name}
licence: Apache-2.0
source: https://example.com/your/repository
entry: @@PKG@@:ext
connector:
  does: Calendar events
  calendar: true
settings:
  calendar:
    type: string
    title: Calendar
    help: The calendar to read.
    required: true
auth:
  type: api_key
  label: API key
  help: Where the owner finds the key.
  inject: {host: api.example.com, header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [calendar:read]
  network: [api.example.com]
"""

CODE_CALENDAR = '''"""@@TITLE@@ for Texzel: your calendar events are read, so Texzel can use them for titles, speaker names and memos."""

from texzel_ext import CalendarEvent, CalendarSource, Health, web

API = "https://api.example.com/v1"


def event_of(raw: dict) -> CalendarEvent:
    return CalendarEvent(id=raw["id"], title=raw["title"], start=raw["start"], end=raw["end"], all_day=bool(raw.get("all_day")), calendar=raw.get("calendar", ""),
                         people=[p["name"] for p in raw.get("people", [])], private=raw.get("visibility") == "private")


class Service(CalendarSource):
    def call(self, ctx, method: str, path: str, **kwargs) -> dict:
        """One request. A refused key, a slow down, a server error and a refusal become the errors that tell Texzel what to do."""
        return web.call(ctx, method, API + path, **kwargs)

    def list_events(self, ctx, start: str, end: str) -> list[CalendarEvent]:
        got = self.call(ctx, "GET", f"/calendars/{ctx.settings['calendar']}/events", params={"from": start, "to": end})
        return [event_of(e) for e in got["events"]]


ext = Service()


@ext.test
def check(ctx) -> Health:
    ext.call(ctx, "GET", "/calendars")
    return Health.ok()
'''

TEST_CALENDAR = '''from texzel_ext.testing import Harness

from @@PKG@@ import ext


def harness() -> Harness:
    return Harness(ext, settings={"calendar": "work"}, secrets={"auth": "test-key"})


def test_the_events_of_the_calendar_are_listed():
    h = harness()
    h.http.get("https://api.example.com/v1/calendars/work/events").respond(200, json={"events": [
        {"id": "e1", "title": "Call Priya", "start": "2026-11-27T10:00:00+00:00", "end": "2026-11-27T10:30:00+00:00", "people": [{"name": "Priya"}]},
        {"id": "e2", "title": "Dentist", "start": "2026-11-28T09:00:00+00:00", "end": "2026-11-28T10:00:00+00:00", "visibility": "private"},
    ]})
    first, second = h.list_events()
    assert (first.id, first.title, first.people, first.private) == ("e1", "Call Priya", ["Priya"], False)
    assert second.private  # Texzel does not keep a private event
    assert h.http.calls[0].headers["authorization"] == "Bearer test-key"


def test_a_refused_key_means_needs_sign_in():
    h = harness()
    h.http.get("https://api.example.com/v1/calendars").respond(401)
    assert h.test().state == "needs_auth"
'''

MANIFEST_REMOTE = """# texzel-extension.yaml
schema: 1
id: @@ID@@
name: @@TITLE@@
version: 0.1.0
summary: Says what @@TITLE@@ does in one sentence.
kind: remote
texzel: ">=0.2"
author: {name: Your name, url: "https://example.com"}
url: https://hooks.example.com/texzel
@@EVENTS@@
permissions:
  data: [recordings:read]
"""

TEST_REMOTE = '''from pathlib import Path

from texzel_ext import fixtures, manifest
from texzel_ext.signing import verify_v1a
from texzel_ext.testing import signed_request, test_keypair

ROOT = Path(__file__).resolve().parents[1]


def test_the_manifest_is_a_remote_one_with_an_https_address_and_known_events():
    man = manifest.load(ROOT)
    assert man["kind"] == "remote"
    assert man["url"].startswith("https://")
    for event_type in man.get("events") or {}:
        assert event_type.endswith(".*") or fixtures.names(event_type)


def test_a_signed_request_is_accepted_and_an_old_one_is_not():
    # This checks the signature rule with the SDK's own key pair. To test your server, post `headers` and `body` to it in the same way,
    # and give it `public_key` as the key of the installation "inst_test".
    private_key, public_key = test_keypair()
    headers, body = signed_request(private_key, "/events", fixture=("recording.processed", "default"), installation="inst_test")
    assert verify_v1a(public_key, headers, body)
    old_headers, old_body = signed_request(private_key, "/events", timestamp=0)
    assert not verify_v1a(public_key, old_headers, old_body)
'''

TEST_NOCODE = '''from pathlib import Path

from texzel_ext import manifest

ROOT = Path(__file__).resolve().parents[1]


def test_the_manifest_is_valid_and_every_template_is_in_the_project():
    man = manifest.load(ROOT)
    assert man["kind"] == "no-code"
    assert [p for p in manifest.validate(man, root=ROOT) if p.level == "error"] == []
    for rel in man["contents"]["templates"]:
        assert (ROOT / rel).read_text().startswith("---")
'''

MANIFEST_NOCODE = """# texzel-extension.yaml
schema: 1
id: @@ID@@
name: @@TITLE@@
version: 0.1.0
summary: Says what @@TITLE@@ gives you in one sentence.
kind: no-code
texzel: ">=0.2"
author: {name: Your name}
contents:
  templates: [templates/example.md]
permissions:
  data: []
"""

TEMPLATE_EXAMPLE = """---
name: Example
---
# {{ recording.title }}

{{ recording.summary }}
"""


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "extension"


def files(name: str, kind: str = "code", connector: str | None = None, ext_id: str | None = None, events: list[str] | None = None) -> dict[str, str]:
    """The files of a new project, as {path: text}."""
    s = slug(name)
    pkg = s.replace("-", "_")
    ext_id = ext_id or f"io.github.you.{s}"
    title = " ".join(w.capitalize() for w in s.split("-"))
    data = "[]" if events else "[recordings:read]"  # the starter reads the title of a recording
    events = events or ["recording.processed"]
    events_yaml = "events:\n" + "".join(f"  {e}: 1\n" for e in events).rstrip("\n")
    handlers = "".join(HANDLER.replace("@@EVENT@@", e).replace("@@FUNCTION@@", "on_" + slug(e.replace("*", "any")).replace("-", "_")) for e in events)
    samples = json.dumps([next((t for t in fixtures.types() if t.startswith(e[:-1])), e) if e.endswith(".*") else e for e in events])  # a type with a sample, for a pattern such as recording.*

    def fill(t: str) -> str:
        return (t.replace("@@ID@@", ext_id).replace("@@PKG@@", pkg).replace("@@TITLE@@", title).replace("@@EVENTS@@", events_yaml).replace("@@DATA@@", data)
                .replace("@@HANDLERS@@", handlers).replace("@@SAMPLES@@", samples))

    out = {"AGENTS.md": AGENTS, ".claude/skills/texzel-extension/SKILL.md": SKILL, "LICENSE": LICENSE_NOTE, ".gitignore": "dist/\n__pycache__/\n.venv/\n",
           ".github/workflows/release.yml": RELEASE_WORKFLOW, ".gitea/workflows/release.yml": RELEASE_WORKFLOW}
    if kind == "code":
        manifest, code, test = {"tasks": (MANIFEST_TASKS, CODE_TASKS, TEST_TASKS), "calendar": (MANIFEST_CALENDAR, CODE_CALENDAR, TEST_CALENDAR)}.get(connector, (MANIFEST_CODE, CODE_PLAIN, TEST_PLAIN))
        out |= {"texzel-extension.yaml": fill(manifest), "pyproject.toml": fill(PYPROJECT), f"src/{pkg}/__init__.py": fill(code), f"tests/test_{pkg}.py": fill(test), "dev/.keep": ""}
    elif kind == "remote":
        out |= {"texzel-extension.yaml": fill(MANIFEST_REMOTE), f"tests/test_{pkg}.py": TEST_REMOTE, "README.md": f"# {title}\n\nYour server receives signed requests from Texzel. See remote-extensions.md in the Texzel docs.\n"}
    elif kind == "no-code":
        out |= {"texzel-extension.yaml": fill(MANIFEST_NOCODE), "templates/example.md": TEMPLATE_EXAMPLE, f"tests/test_{pkg}.py": TEST_NOCODE}
    else:
        raise ValueError("kind must be code, remote or no-code")
    return out


def write(dest: Path, **kw) -> list[str]:
    """Make the project. Refuses a folder that is not empty."""
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise FileExistsError(f"{dest} is not empty.")
    made = []
    for rel, text in files(**kw).items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        made.append(rel)
    return sorted(made)
