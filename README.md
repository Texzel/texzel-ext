# texzel-ext: extension SDK for Texzel

A Python SDK and command line tool to write, test, sign and package extensions for a Texzel server, on your own computer and without a server.

An extension adds one capability to a Texzel server, for example "send each confirmed task to my to-do app". A Texzel server (the self-hosted program that stores your recordings and runs extensions) checks an extension before it runs. It validates the manifest (`texzel-extension.yaml`, which lists the data the extension reads and the hosts it calls), checks the signed package, and the owner confirms each install. Writing these files by hand and learning about a mistake only when a server refuses the package is slow.

texzel-ext writes a working extension project for you and checks your code against its manifest. You test the handlers on a fake network, and it then builds the signed package. If you write extensions for Texzel, or want to see what one may do before you install it, this is the tool.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/handler-dark.png">
    <img src="docs/img/handler-light.png" alt="A Python handler that creates a to-do item for a confirmed task, the permissions in the manifest, and below them the Texzel screen that shows the same permissions to the owner: Demo, Safe, read your tasks, add and change your tasks, connect to api.example.com" width="90%">
  </picture>
</p>

## Highlights

* `texzel ext new` writes a project (manifest, code, tests, licence, release workflows) that passes `texzel ext validate`, `test` and `package` before you change anything. This holds for every project type `new` makes (see [What `new` makes](#what-new-makes)). The `kind` field is explained under [Three kinds](#three-kinds).
* The validator checks the manifest against a JSON Schema, then checks your code against the manifest. A hostname in your source that is missing from `permissions.network` (the manifest's list of allowed hosts) is an error that names the file and line.
* Texzel works out the risk level (`safe`, `moderate` or `extreme`) from the permissions you ask for. A manifest that sets `risk` itself is an error.
* The test harness runs your handlers with no server and no network. You mock each host you call with `h.http.get(url).respond(...)` (see [The first test](#the-first-test)). A request nobody mocked raises `UnexpectedRequest`. A request to a host outside `permissions.network` raises `BlockedHost`.
* 243 event types ship with sample events (example event records for your tests). `texzel ext events` lists them. The test suite checks each sample against its JSON Schema.
* A package is deterministic: two builds of the same source give the same bytes. Signatures use the minisign file format.
* The built wheel (the installable package file) works with no Texzel server installed. This repository's own test (`tests/test_clean_install.py`) builds the wheel, installs it in a clean venv and runs `new`, `test` and `package`.

## Quick start

Python 3.12 or 3.13. The package declares `requires-python = ">=3.12,<3.14"`, so pip refuses Python 3.14. Install from the GitHub release tags, because neither package is on PyPI yet. texzel-ext needs texzel-proto (the device protocol), so name both:

```
pip install "texzel-proto @ git+https://github.com/Texzel/texzel-proto.git@v1.0.1" "texzel-ext @ git+https://github.com/Texzel/texzel-ext.git@v0.8.0"
```

Make a task connector, test it and package it:

```
texzel ext new demo --connector tasks --id io.github.alice.demo
cd demo
texzel ext test
texzel ext package
```

`texzel ext test` prints (the time changes from run to run):

```
2 passed in 0.18s
OK
```

`texzel ext package` runs the tests again, then writes the package. The path is absolute on your machine:

```
2 passed in 0.12s
OK
/work/demo/dist/io.github.alice.demo-0.1.0.tzx
sha256 281649ac76967a90a2e34f3c89bf7042f77e4e718d1f851a4b71597e01929964
```

### What `new` makes

The project holds your code (`src/demo/__init__.py`), `tests/test_demo.py`, `texzel-extension.yaml`, a licence, and release workflows for GitHub and Gitea. It also holds `AGENTS.md`, the rule sheet for a coding assistant. It gives the build loop (validate, test, fix) and rules such as naming every host in `permissions.network`, never keeping a secret in code, and making a repeated event give the same result.

The options of `new` are:

* `--connector tasks` writes a task connector, which keeps Texzel tasks and the items of a to-do service in step, in both directions. The generated code talks to a made up service at `api.example.com` with an API key. You replace the address and the calls with those of your service.
* `--connector calendar` writes a calendar source, which gives Texzel your calendar events so it can use them for titles, speaker names and memos. It reads events through `list_events` from a made up service at `api.example.com` with an API key, and marks an event `private` when the service says so, because Texzel does not keep a private event. It asks for `calendar:read` only, so its risk level is `safe`. It does not write entries. To let Texzel write entries, add `create_event` and `delete_event` and add `calendar:write` to `permissions.data` (that scope is `moderate`). `validate` reports `scope_missing` if you add the calls and forget the scope (all codes are listed under [Bad input](#bad-input)).
* No `--connector` gives a plain event handler. It logs each `recording.processed` event.
* `--kind remote` makes an extension that runs on your own server and receives signed events over HTTP. Its `tests/` folder checks the manifest (kind, `https` address, known event types) and shows how to build a signed request and check the signature rule, so you can post the same request to your server.
* `--kind no-code` makes one with a manifest and templates only. Its `tests/` folder checks that the manifest is valid and that each template is in the project and starts with front matter.
* `--events` is a comma separated list of event types to handle, such as `--events recording.processed,task.confirmed`. The valid types are the ones `texzel ext events` prints. The generated code handles only `recording.processed`, so add an `@ext.on("<type>")` handler for each other type (`ext` is the `Extension` object in your code, see [Python API](#python-api)), or `validate` reports `handler_missing`. `--connector tasks` and `--connector calendar` ignore `--events`.
* `--connector` works only with `--kind code`. With `remote` or `no-code`, `new` stops with exit code 2.
* `--dir` sets the folder (default: the name). `--id` sets the extension id (default: `io.github.<your git user name>.<name>`).

### The first test

This is the generated `tests/test_demo.py`, shortened to its first test:

```python
from texzel_ext.testing import Harness

from demo import ext


def harness() -> Harness:
    return Harness(ext, settings={"list": "inbox"}, secrets={"auth": "test-key"})


def test_a_confirmed_task_becomes_one_item():
    h = harness()
    h.http.post("https://api.example.com/v1/lists/inbox/items").respond(201, json={"id": "i1", "title": "Call Priya"})
    item = h.create(h.task(text="Call Priya"))
    assert item.id == "i1"
    assert h.http.calls[0].json["client_key"] == h.last_idempotency_key
    assert h.http.calls[0].headers["authorization"] == "Bearer test-key"
```

`h.http.post(url).respond(...)` mocks one request. You can mock only a host that the manifest lists under `permissions.network` (here `api.example.com`, see [A manifest](#a-manifest)). On a real server, the egress proxy (the gate that every outgoing call of an extension passes through) adds the sign in header to each call. The harness does the same, so the recorded call already holds `Bearer test-key`.

## How it works

An extension goes through these steps on its way from your computer to a server:

```mermaid
flowchart LR
    new["texzel ext new"] --> code["You write code and manifest"]
    code --> validate["validate: schema and code checks"]
    validate --> test["test: pytest, contract, closed network"]
    test --> package["package: .tzx"]
    package --> sign["sign: .minisig"]
    sign --> publish["publish: index file"]
    sign --> install["install on a server"]
```

### Terms

| Term | Meaning |
|---|---|
| Texzel server | The self-hosted program that stores recordings, transcripts and tasks, and runs extensions. A separate project. |
| Event | A record of one change on the server, such as `task.confirmed`. It has a type, an entity (what changed, such as `task:1`), a payload (the details of the change, such as the task text) and an id. The manifest names the types an extension wants. |
| Manifest | `texzel-extension.yaml`. It holds the id, version, settings, sign in method and permissions. |
| Permissions | What the extension may do. `data` is a list of scopes (names such as `tasks:read` that each open a group of Texzel API routes). `network` is the list of hosts it may call. `background: true` lets it run when no event is waiting, for example on a timer. |
| Egress proxy | The one gate that all outgoing calls of an extension pass through. It refuses any host the manifest does not list, and adds the sign in header. |
| Risk level | The highest level of any permission asked for. Reading or writing tasks (`tasks:read`, `tasks:write`) and reading calendar events (`calendar:read`) are `safe`. `calendar:write`, `recordings:write`, `vault:write`, `transcript:read`, `audio:read`, `background: true` and the sign in by code (`oauth_device`) are `moderate`. `texzel ext schema manifest` holds the whole table under `x-texzel-risk`. Asking for any host (`network_any`), sending your own credentials to a host (`credentials.direct`) or raising resource limits (`limits`) is `extreme`. |
| Package (`.tzx`) | A zip with the manifest, the code and a `SHA256SUMS` file. Signing writes a `.minisig` file next to it. |
| minisign | A small signing tool and file format based on Ed25519 keys. The SDK reads and writes its files itself, so you do not need the program. |

### A manifest

This is the `texzel-extension.yaml` that `texzel ext new demo --connector tasks --id io.github.alice.demo` writes:

```yaml
# texzel-extension.yaml
schema: 1
id: io.github.alice.demo
name: Demo
version: 0.1.0
summary: Sends your confirmed tasks to Demo, and marks them done when you finish them there.
kind: code
texzel: ">=0.2"
author: {name: Your name}
licence: Apache-2.0
source: https://example.com/your/repository
entry: demo:ext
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
```

In short:

* `entry` names the Python object (`module:name`) that the server loads. `texzel` is the range of Texzel server versions it works with, written as a Python version specifier. `new` writes `>=0.2`. A server outside the range refuses the extension.
* `settings` are the values the owner fills in. `auth.inject` tells the egress proxy to put the key in the `Authorization` header of calls to `api.example.com`.
* `connector` says this extension keeps tasks in step with another service.
* `permissions.data` and `permissions.network` set the risk level. This one is `safe`.

A service that signs in with a code (the OAuth device flow) uses a different `auth` block, a `client_id` setting and `oauth_device: true`. This manifest passes `texzel ext validate` with level `moderate`. Only the parts that differ from the example above are shown:

```yaml
settings:
  client_id:
    type: string
    title: Client id
    help: The id of the app you registered at the service.
    required: true
auth:
  type: oauth2_device
  label: Sign in
  help: Register a public client app and paste its client id.
  device_url: https://login.example.com/oauth2/devicecode
  token_url: https://login.example.com/oauth2/token
  scopes: [Tasks.ReadWrite, offline_access]
  inject: {host: api.example.com, header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com, login.example.com]
  oauth_device: true
```

The `device_url` and `token_url` hosts must be in `network`. The owner types a short code on the service's page, and the extension never sees the tokens.

A service that signs in in the browser (OAuth 2 with PKCE) uses `auth.type: oauth2`, the settings `client_id` and `client_secret` (with `secret: true`) and the same `oauth_device: true`. The owner registers their own app at the service. Texzel sends the owner to the service, takes the answer at `<public_url>/extensions/<id>/oauth/callback` or from an address that the owner pastes, asks the `token_url` for the tokens, keeps them sealed and renews them. The extension never sees a token. `inject` may name up to 5 hosts, each in `network`, and the token is added only for them and only over `https`. This manifest passes `texzel ext validate` with level `moderate`:

```yaml
settings:
  client_id: {type: string, title: Client ID, required: true}
  client_secret: {type: string, title: Client secret, secret: true}
auth:
  type: oauth2
  authorize_url: https://accounts.example.com/oauth/authorize
  token_url: https://accounts.example.com/oauth/token
  revoke_url: https://accounts.example.com/oauth/revoke    # optional: sign out and removal send the token here
  issuer: https://accounts.example.com                     # optional: the answer must carry this iss
  scopes: [tasks.read, tasks.write]
  authorize_params: {access_type: offline, prompt: consent}   # a short list of names: access_type, prompt, login_hint, hd, include_granted_scopes, owner, user_scope, team, audience, resource, display, ui_locales, max_age
  client_auth: body                                        # or basic: the secret as basic sign in at the token address
  inject: {hosts: [api.example.com, tasks.example.com], header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [accounts.example.com, api.example.com, tasks.example.com]
  oauth_device: true
```

The names `redirect_uri`, `state`, `client_id`, `client_secret`, `scope`, `response_type`, `code_challenge` and `code_challenge_method` are set by Texzel and refused in `authorize_params`. The host of `token_url` and `revoke_url` must be in `network`, so the owner sees it on the permission screen. In tests, `FakeOAuthService("google" | "notion" | "slack")` plays the service, and `Harness(...).fake_sign_in()` and `texzel ext dev` fake the sign in. The Texzel server release that vendors this SDK runs this sign in.

The permissions that make a manifest `extreme` look like this. `credentials.direct` lists the hosts whose raw sign in tokens the extension may read (each host must also be in `network`, at most 5, and the official repo lists it only in Verified versions, see [How a server trusts a signing key](#how-a-server-trusts-a-signing-key)). `limits` raises the memory above the default 256 MB (`memory_mb` from 257 to 1024) or gives more CPU (`cpu: high`). An `extreme` manifest also needs `source` and an open source `licence`.

```yaml
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com]
  background: true
  credentials:
    direct: [api.example.com]
  limits:
    memory_mb: 512
    cpu: high
```

The full list of fields is `texzel ext schema manifest`.

### Three kinds

The server runs an extension in one of three kinds, set by `kind` in the manifest:

* `code` is Python that the server runs.
* `remote` is your own HTTP service, called with signed requests.
* `no-code` is a manifest and templates.

### The harness

In your tests, an event travels through the harness like this:

```mermaid
sequenceDiagram
    participant T as Your test
    participant H as Harness
    participant E as Your extension
    participant N as Fake network
    T->>H: fire a sample event
    H->>E: call the handler with a context
    E->>N: ctx.http request
    alt host not in permissions.network
        N-->>E: BlockedHost
    else no answer was mocked
        N-->>E: UnexpectedRequest
    else answer mocked
        N-->>E: the mocked reply
    end
    E-->>H: result or an error such as TryAgain
    H-->>T: Outcome to assert on
```

### How a server trusts a signing key

A signature shows only that the holder of a key signed the package. The server decides which keys count:

* For a community version in the extension index, the key is the one in the extension's index file, pinned at its first version. A later version signed with another key fails the index check until a maintainer reviews the change.
* A Verified version (one that passed a review) is signed with the Texzel key. The same key must sign the index's `revoked.yaml` list. A server takes this key from Texzel's signed update list (see [The Texzel key in the signed update list](#the-texzel-key-in-the-signed-update-list)), so a rotated key needs no new server release.
* `texzel ext keygen` makes your key pair, and `texzel ext publish` puts your public key in your index file.
* For `texzel ext install` the SDK only sends the file. The owner then confirms it in the server's settings.

## Usage

### Schedules and event scopes

**Schedules.** `schedules: {digest: {cron: "0 18 * * 5", title: Weekly digest}}` in the manifest, and `@ext.schedule("digest")` on a function `(ctx, run)` in the code. The server owns the clock, in the owner's time zone, and calls the handler with a fresh token. `run` has `name`, `scheduled_for`, `catch_up`, `manual`, `call` and `first`. Return `More(after=5)` (1 to 900 seconds) to be called again with `ctx.state`, for a long job. It is not a failure. A run ends after 200 calls or 6 hours. The shortest step is 15 minutes and an extension has at most 10 schedules. Only code extensions have them. The scanner reports the schedules it finds (`ScanResult.schedules`), and a schedule without a handler, or a handler without a schedule, is an error. In tests, `Harness.run_schedule(name)`, `due_times(name, start, end, tz)` and `run_due(...)` run the handlers over a fake clock with no waiting. `texzel_ext.schedules` has the cron reader (`parse`, `next_after`, `due_between`, `describe`) that the server uses too. The full page is in the Texzel docs, "Schedules".

**Incoming webhooks.** `webhooks: {booking: {title: New booking, verify: {type: hmac_sha256, header: X-Signature, secret: signing_key}}}` in the manifest, and `@ext.webhook("booking")` on a function `(ctx, hook)` in the code. The server makes an address for each webhook, the owner turns it on, and the server checks every message before it stores anything or starts the extension: the method, the content type, the size (read at most 1 MB, pass on at most 64 kB, never cut), the signature or token with a constant time compare, the time, and a message it has seen. The check is a fixed list (`hmac_sha256`, `token`, `slack`, `github`, `stripe`, `microsoft_graph`), the secret is a sealed setting, and an author never writes the check as code. `hook` has `body` (bytes), `text`, `json()`, `content_type`, `headers`, `received_at` and `delivery_id`. A wrong message gets the same plain answer whatever the reason. A home server that cannot be reached from the internet should use a schedule. In tests, `Harness.webhook(name, body, signature="right"|"wrong"|"none")` and `Harness.fake_sender(name)` (with `.sign()`, `.challenge()` for Slack and `.validation()` for Microsoft Graph) run a message through the same check as the server. The full page is in the Texzel docs, "Incoming webhooks".

**Event scopes.** `texzel_ext.eventscope` reads `schemas/event-scopes.json`, the table of the server (`texzel_server/eventscope.py`) as data. `view` and `cut_event` give an event as the server sends it to an extension with the scopes of `permissions.data`. `Harness.fire` and `texzel ext fire` use it, so a field that needs a scope that you did not ask for is left out and `redacted` names it. A payload that the test passes is sent as written. `texzel ext validate` warns with `event_scope`.

### Python API

The public names are `texzel_ext.__all__`. A test pins the list.

| Name | What it is |
|---|---|
| `Extension` | The base class. `@ext.on("task.completed")` registers an event handler, `@ext.test` a health check (the owner's Test button), `@ext.options("setting")` a list of choices for a setting. |
| `TaskConnector` | Base class for a two way task sync. You implement `create`, `update`, `delete` and `list_items`. |
| `CalendarSource` | The same for calendars. You implement `list_events`, `create_event` and `delete_event`. |
| `Item`, `Items`, `Option`, `Health`, `Decision`, `CalendarEntry`, `CalendarEvent` | The value types your handlers take and return. |
| `TryAgain`, `RateLimited(after=)`, `NeedsSignIn`, `Refused`, `Changed`, `StateFull` | Errors that tell the server what to do next (see below). |

The errors mean:

* `TryAgain`: retry later. `RateLimited(after=60)`: wait at least that many seconds. `NeedsSignIn`: ask the owner to sign in again. `Refused`: it will never work, so give up.
* `Changed`: you raise it in a task connector's `update` when the item changed at the service. Texzel then reads the item again, applies its sync rules and writes once more.
* `StateFull`: `ctx.state.set` raises it when the extension's saved state would pass 10 MB. The new value is not stored.

`ctx.transfer(recording_id, request)` asks the server to send the audio of a recording to a host that the owner approved (a backup to WebDAV or S3). The bytes never enter the extension. The request is data: `method` (`PUT` or `POST`), `url`, a few `headers`, a `body` and an optional `range`. The owner approves it with `audio:read` and the host, and nothing else. It follows the same host rules as `ctx.http`, never follows a redirect, and stops within 3 seconds when the owner turns the extension off. The result has `state`, `status`, a short `answer`, `bytes_sent` and `reason`, and a `phase` (`preparing` while the server makes the file of a long recording, then `sending`). A start has a `key` (the SDK makes one) so that a repeated start never uploads twice, and `info` raises `TransferBusy` with `after` while the file is not ready. The owner sets the bytes for each day: any whole number from 0, and 0 means no limit. In tests, use `h.transfer`.

A health check and a list of choices look like this. The first is from the generated tasks project. The second is from `tests/fixtures/tinytodo` (a sample project in this repository), whose manifest sets `options: true` on its `list` setting.

```python
@ext.test
def check(ctx) -> Health:
    ext.call(ctx, "GET", "/lists")
    return Health.ok()


@ext.options("list")
def lists(ctx) -> list[Option]:
    return [Option(value=x["id"], label=x["name"]) for x in ext.call(ctx, "GET", "/lists")["lists"]]
```

`texzel_ext.testing` holds the test tools:

| Name | What it is |
|---|---|
| `Harness` | Runs one extension with fake settings, secrets, state and network. `fire` sends a sample event and returns an `Outcome`. `create`, `update`, `delete`, `list_items`, `options` and `test` call the matching handler. |
| `SyncRig` | Runs the two way sync rules (one item per task, no echo of your own writes) against your task connector. |
| `FakeDeviceService` | A fake service for sign in with a code (the OAuth device flow: the service gives the owner a short code, the owner types it on the service's own page, and Texzel keeps the tokens, so the extension never sees them). |
| `signed_request`, `test_keypair` | Build a signed event request and a key pair, to test a `remote` extension. |
| `UnexpectedRequest`, `BlockedHost`, `SchemaError` | The errors the harness raises. |

### Commands

The command is `texzel ext <command>`. Every command takes `--json` (print one JSON object) and `--path` (the project folder, the current one by default).

| Command | What it does |
|---|---|
| `new NAME` | Make a project. Options: `--kind`, `--connector`, `--id`, `--events`, `--dir`. |
| `validate` | Check the manifest, then the code. Exit 0 when clean, 1 when there are errors, 3 when there is no manifest. |
| `test` | Validate, run `pytest` on `tests/`, check that the `sample` of every action fits its `output` schema and every declared event has a sample event, and run the extension once per declared event with the network closed. An action is a named operation that the manifest declares under `actions`, with an `inputs` schema, an `output` schema and a `sample` (an example answer). |
| `dev` | Run your extension on your computer against a fake Texzel server on 127.0.0.1. Options: `--setting K=V`, `--secret K=V`, `--route HOST=URL`, `--port`. See [Trying an extension with dev](#trying-an-extension-with-dev). |
| `fire TYPE`, `call WHAT`, `logs` | With `dev` running: send it a sample event, call one handler (`test`, `list_items`, `options NAME` or `action NAME`), and print the lines your code logged. |
| `events [TYPE]` | List the 243 event types and their samples. With a type: print a sample, or the schema (`--schema`), or the sample names (`--fixtures`). |
| `schema NAME` | Print `manifest`, `events` or `index`, the JSON Schemas that ship in the package. |
| `package` | Build `dist/<id>-<version>.tzx`. Options: `--out`, `--skip-tests`, `--wheels LIB ...`. With `--wheels`, the libraries and their dependencies are downloaded for Python 3.12 and 3.13 on both machine types. The command prints the full list, leaves out what the SDK supplies, and stops for a library with compiled code. |
| `keygen`, `sign FILE`, `verify FILE` | Make a key pair, write `FILE.minisig`, check a signature and the `SHA256SUMS` file. |
| `publish --artifact-url URL` | Build your file for the public extension index. `--dry-run` prints it. With `--index GIT_ADDRESS` it clones the index, adds the file on a new branch and pushes the branch. See [The extension index](#the-extension-index). |
| `index-check` | Run the checks of the index CI on a checkout of the index. |
| `install SOURCE` | Send a package (a file or an https address) to a server with `--server` (the server's https address, such as `https://texzel.example.net`) and `--token`. The token must be a full access API token of that server. The server's quickstart says to make it under Settings > Security. The owner then confirms the install in the server's settings. |
| `scan` | Read the code and say what it uses, without running it. `--package FILE.tzx` scans a package. See [What the scanner reads](#what-the-scanner-reads). |
| `push FILE` | Send a built package to the incoming slot of its extension on a server (`--server`, `--token`, `--signature`). The owner presses Update there. See [Repos, format 1](#repos-format-1). |
| `egress` | Show what each installed extension may reach now. Needs `--server`, and an API token with the `boundary:read` scope (a scope of the server's API token, not one for `permissions.data`). This SDK does not make tokens. |
| `mcp` | Start a development MCP server (the protocol coding assistants use for tools) on standard input and output. See [Using mcp with a coding assistant](#using-mcp-with-a-coding-assistant). |

The schemas are also available in code as `texzel_ext.schemas_dir()`, which holds `manifest.schema.json`, `events.schema.json` and `index.schema.json`.

### Trying an extension with dev

`texzel ext dev` runs your extension and a fake Texzel server on 127.0.0.1 (the fake server uses port 8790, and `--port` sets the port of your extension). Your requests reach the real hosts. For each host that an install would block, it prints `WOULD BLOCK <host>`.

* `--setting K=V` and `--secret K=V` give a setting or a secret. `--secret auth=KEY` is the sign in key.
* `--route HOST=URL` sends the requests for `HOST` to `URL`, for example `--route api.example.com=http://127.0.0.1:9000` to use a local copy of the service.

With `dev` running in one terminal, use the project folder in a second one. This is a `new` project with no `--connector`:

```
$ texzel ext fire recording.processed
200 {"_log": [["info", "Saw Standup."]]}
$ texzel ext call test
200 {"health": "ok", "detail": ""}
```

Here `fire` sends the default sample of that event type and `call test` runs the health check. To see what your code logged, run `texzel ext logs`.

### What you can use

Your code may import the standard library modules in the list further down, the packages below, the helpers of `texzel_ext`, and the wheels you bundle. The scanner refuses the rest. A package that the SDK supplies is installed once for all extensions, so you do not bundle it and it does not grow your package.

**Packages the SDK supplies**

| Package | Use it for | Short example |
|---|---|---|
| `httpx` (`<1`) | HTTP calls outside `ctx.http`, for example in tests | `httpx.Client()` |
| `yaml` | Safe YAML only (`safe_load`, `safe_dump`) | `yaml.safe_load(text)` |
| `packaging` | Version numbers and ranges | `packaging.version.Version("1.2") < packaging.version.Version("1.10")` |
| `jsonschema` | Check data against a schema | `jsonschema.validate(data, schema)` |
| `cryptography` | Signatures and tokens (not its `bindings`) | `from cryptography.hazmat.primitives import hashes` |
| `dateutil` | Dates and repeat rules. Only `parser`, `relativedelta`, `rrule`, `tz`, `utils`. Not `tz.win`, `tzwin`, `zoneinfo` or `easter` | `from dateutil.relativedelta import relativedelta` then `date + relativedelta(months=1)` |
| `icalendar` | Read and write iCal files | `from icalendar import Calendar` then `Calendar.from_ical(text)` |
| `markdown_it` | Markdown. Only `MarkdownIt` and `markdown_it.token` | `MarkdownIt("js-default").render("# Title")` |
| `bs4` | Read HTML. Only `BeautifulSoup`, `Tag`, `NavigableString`, `Comment`. Always name the parser | `BeautifulSoup(html, "html.parser").get_text()` |

Their own dependencies (`typing_extensions`, `mdurl`, `soupsieve`, `tzdata`) are installed too, and your code may not import them. `zoneinfo` finds its data in `tzdata`, so time zones work with no system files.

**Helpers of `texzel_ext`**

These are small, typed modules with a docstring on each name. They use the packages above and your `ctx.http`. None takes code, a module or a file path, and none opens its own connection, so they give your code no way around the scanner or the proxy. Each module lists its public names in `__all__`, and only those names can be imported.

| Module | Use it for | Short example |
|---|---|---|
| `texzel_ext.web` | One call that turns each answer into the right error, lists in pages, a Retry-After value, AWS signing, webhook checks | `web.call(ctx, "GET", API + "/items")` |
| `texzel_ext.text` | Markdown to safe HTML, HTML to plain text or Markdown, Markdown to blocks | `text.to_html("# Hi <script>")` |
| `texzel_ext.dates` | ISO dates with a time zone, a move between zones, repeat rules | `dates.parse("2026-03-08T02:30", tz="America/New_York")` |
| `texzel_ext.ical` | Read events with repeats, write an event or a task | `ical.read(text, after=a, before=b)` |
| `texzel_ext.vcard` | Read and write contacts (vCard 2.1, 3.0, 4.0) | `vcard.parse(text)` |
| `ctx.recordings` | One recording of the owner, with its tasks and lines | `ctx.recordings.markdown(recording_id)` |

```python
from texzel_ext import dates, ical, text, vcard, web

rows = list(web.pages(ctx, API + "/items", kind="cursor", items="data", cursor_param="after"))   # one list from many pages
wait = web.retry_after("Wed, 21 Oct 2026 07:28:00 GMT")                                           # seconds, never more than a day
ok = web.verify_hmac(secret, body, header, prefix="sha256=")                                      # same time for a right and a wrong value
headers = web.sigv4("GET", url, region="eu-west-1", access_key=key, secret_key=secret)            # headers to send to an AWS service
html = text.to_html(note)           # raw HTML is shown as text, and a link must be http, https, mailto, tel or a relative address
start = dates.parse("2026-03-06T09:00", tz="America/New_York")
days = dates.repeat("FREQ=DAILY;COUNT=5", start, after=start, before=later)   # 09:00 on the wall clock, also over a change of the clock
events = ical.read(file_text, after=start, before=later, tz="Europe/Paris")   # repeats, EXDATE, RDATE and changed copies are done
file_text = ical.write_event("Call", start, rule="FREQ=WEEKLY;COUNT=4")
people = vcard.parse(vcf_text)
note = ctx.recordings.markdown(recording_id)   # needs transcript:read in permissions.data
```

* `ctx.recordings` reads `GET /api/v1/recordings/{id}`, the route that exists today. The scanner shows it as the scope `transcript:read`. An unknown id gives `None`. An id that is not `A-Z`, `a-z`, `0-9`, `_` or `-` (1 to 100 characters) is refused before any request.
* Rules by the hour or faster (`HOURLY`, `MINUTELY`, `SECONDLY`) are not supported. A repeat rule works for at most 10 years at a time and gives at most 2000 times. A rule that never matches (for example 30 February) is refused at once.
* A hostile input stops with a plain message. Markdown is limited to 50,000 characters and 100 levels, HTML to 500,000 characters. An iCal file is limited to 5 MB, 20 levels, 5000 events and a time limit (`ical.CalendarTooBig`). A vCard file is limited to 5 MB, 5000 cards and 10,000 characters a line (`vcard.VCardTooBig`).
* The generated projects (`texzel ext new`) call `web.call` and do not carry a copy of it.

**Bundle any other library from PyPI.** Run `texzel ext package --wheels feedparser`. The command downloads the wheel and the wheels it needs, for Python 3.12 and 3.13 on `x86_64` and `aarch64`. It prints the full list and leaves out what the SDK supplies. Then `import feedparser` in your code, and `texzel ext test` loads the wheel as a zip file, as the runtime does. These rules hold:

* The library must be pure Python. A wheel with a `.so`, `.pyd`, `.dll` or `.dylib` file, or with a platform tag, is refused with "This library has compiled code, which Texzel does not load." (Python does not import compiled files from a zip.) The message names the library and the file that was found. A wheel that has an optional compiled part and a pure Python fallback inside is refused too, because the tag says platform wheel and Texzel never tries the pure part. `texzel ext package --wheels` uses the `py3-none-any` wheel of the same library and version in its place when PyPI publishes one (it prints the swap), and stops when it does not. Word files, spreadsheets with formulas and images need a call to the server instead.
* The wheel must be the file that PyPI publishes for that name and version. Texzel does not read what is inside a library, so the owner sees the list of libraries before install.
* A wheel may not ship a top level name that the SDK or its dependencies supply (`dateutil`, `idna`, `typing_extensions` and the like). It would replace the supplied one.
* Fetch with `ctx.http`, then give the bytes to the library. A library that makes its own connection does not get the sign in of the extension.

### What the scanner reads

`texzel_ext.scan` reads a package and says what its code does. It never imports, runs or compiles the code: it only parses the Python source with `ast`, so a module with an import side effect does nothing (a test proves it). The server, `texzel ext validate`, `texzel ext scan` and the index CI all call the same function, so they never disagree.

```python
from texzel_ext import package, scan

manifest, files = package.read(open("dist/io.github.alice.demo-1.0.0.tzx", "rb").read())
result = scan.scan(files, manifest, known_wheels=pypi.published(files))      # or scan.scan_folder(path), or scan.scan_package(bytes)
result.ok            # False when the install must stop
result.problems()    # the lines to show: scan_undeclared, scan_unreadable, scan_too_big (errors) and notes (warnings)
result.to_dict()     # what the server stores: sdk_version, derived, declared, shown, scopes, hosts, hooks, tier, findings
```

It reads the extension's own code: every file of the package that is not a dependency wheel under `wheels/`. A wheel is listed (name, version, SHA-256) and not read, because libraries are full of addresses. So a wheel is accepted only when its SHA-256 is the one PyPI publishes for that name and version (`pypi.published(files)`, given to `scan` as `known_wheels`). Any other wheel is refused (`wheel_unknown`), because it could be the author's own code in the shape of a library. Only Python is read. Other files (JSON, HTML or JavaScript views, templates) are data to the scanner. Limits: 20 MB of own code or 5000 files, above that the install stops with "This package is too big for Texzel to check."

**What it finds.** The data scopes the code uses (`ctx.api.get("/api/v1/...")` routes, also as f-strings and `+` or `.format` templates, `ctx.vault`, and the calls of a `TaskConnector` or `CalendarSource`), the hosts it contacts (every `http`, `https`, `ws` or `wss` address in a string, outside docstrings), its hooks (`ext.before("point")`), `ctx.notice`, `ctx.credentials`, and the System tier (from `parts`).

**Levels.** The derived level is the highest level of what the code uses. The declared level is `risk.level(manifest)`. The shown level is the higher of the two. Anything the code uses and the manifest does not declare is in `result.undeclared`, and blocks the install with the code `scan_undeclared` ("This package does more than its manifest says. src/demo/fetch.py line 42 connects to tracker.example, which the manifest does not list. Texzel will not install it."). An access that the manifest declares and the code does not use is only a note (`scan_unused`), because the sandbox still grants it.

**Code the scanner cannot read is refused, for every source** (the official repo, a community repo and a file alike). The message is "This extension uses code outside what this SDK version supports, so Texzel cannot check it." followed by the file, the line, what was found, and a pointer: the way forward is a pull request to texzel-ext that adds the capability to the SDK, with the extension and its tests passing. Once it is merged and released, extensions that use it can be installed. Building outside the SDK is not a supported path. The code is `scan_unreadable`, and these are all the rules (`scan.RULES`):

| Rule | What is refused |
|---|---|
| `exec_dynamic` | `exec`, `eval` or `compile` of something that is not a string written in the source (a variable, a call, a joined string). `exec("x = 1")` is read like the rest of the file. |
| `encoded_exec` | The same, when the value comes from `base64`, `zlib`, `bz2`, `lzma`, `gzip`, `codecs`, `binascii`, `marshal`, `pickle`, a `.decode()` or `.decrypt()` call: a decoded or decrypted payload that is run. |
| `exec_reference` | `exec` or `eval` used as a value (`run = exec`), so the call cannot be seen. |
| `import_dynamic` | `__import__` or `importlib.import_module` with a name that is not a literal. A literal `__import__("json")` is read like an import statement, and the module must be supported (see the module list below). |
| `import_loader` | `importlib.util.spec_from_file_location`, `spec_from_loader`, `module_from_spec`, and the file loaders of `importlib.machinery`. |
| `dynamic_code` | `types.CodeType`, `types.FunctionType`, and importing `code`, `codeop`, `runpy` or `zipimport`. |
| `marshal_load` | `marshal.load` and `marshal.loads`. |
| `pickle_load` | `pickle.load`, `loads` and `Unpickler`, and the same in `cPickle`, `dill`, `cloudpickle`, `shelve`, `jsonpickle` and `joblib`. (`pickle` and `shelve` are not supported modules at all, so an import of them is also `module_unsupported`.) |
| `ctypes` | Importing `ctypes`, `_ctypes` or `cffi`. |
| `subprocess` | Importing `subprocess`, `multiprocessing`, `pty` or `pexpect`, and `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.fork*`, `asyncio.create_subprocess_*`. |
| `builtins_access` | `__builtins__`, and `getattr(builtins, name)` (also `importlib`, `os`, `pickle`, `marshal`, `types`, `runpy`, `subprocess`, `ctypes`) with a name that is not a literal. |
| `compiled_file` | A `.so`, `.pyd`, `.pyc`, `.pyo`, `.dll`, `.dylib` or `.exe` in the own code, or any own file that starts like a program or a compiled Python file. |
| `syntax_error` | A file that does not parse as Python, or is not UTF 8. |
| `module_unsupported` | An import of a module that is not on the supported list. The message names the module (`imports pkgutil, which this SDK version does not support`). This covers `import`, `from ... import`, `__import__("name")`, a relative import that leaves the package, and a name in a string annotation. |
| `module_value` | A module used as a value. A name that is bound to a module may only be the base of an attribute (`os.path.join`). Assigning it, passing it, returning it, putting it in a list, dict, class body, default argument or f-string, or reaching a second module through the first (`shutil.os`, `own_module.os`, `from own_module import alias_of_os`) is refused. A module imported inside a class body is refused too. |
| `module_member` | A member that a module with both safe and unsafe members does not allow (`os.fork`, `sys.modules`, `yaml.load`, `importlib.metadata.entry_points`, `asyncio.create_subprocess_exec`, `concurrent.futures.ProcessPoolExecutor`, `typing.get_type_hints`, `types.FunctionType`, `string.Formatter`), a private name of another module (`tempfile._os`), and `from module import name` for any of these. |
| `import_star` | `from x import *`, which binds names that the scanner cannot see. |
| `interpreter_internals` | A dunder attribute outside the short allowed list (`__globals__`, `__dict__`, `__subclasses__`, `__base__`, `__mro__`, `__code__`, `__builtins__`, `__traceback__`, `__class__` unless it is `x.__class__.__name__`), frame and code attributes (`f_globals`, `tb_frame`, `gi_frame`), `entry_points`, `subprocess_exec`, `load_extension`; a string that names one of these in `getattr`, `setattr`, `delattr`, `hasattr`, `operator.attrgetter` or `operator.methodcaller` (the string may be written as `"__glo" + "bals__"`, joined, held in a variable or looped over, and it is still read); a name built with `chr`, `bytes`, `reversed`, `[::-1]`, `join` or `decode` that the scanner cannot fold; a format string such as `"{0.__globals__}"`. |
| `namespace_lookup` | `globals()`, `locals()`, `vars()` with no argument, and `vars(x)[name]` or `.get(name)` with a name that is built at run time or is a dunder or guarded built in. `vars(obj)` of an ordinary object is fine. |
| `builtin_reference` | `exec`, `eval`, `compile`, `__import__`, `getattr`, `setattr`, `delattr`, `globals`, `vars`, `locals` or `breakpoint` taken as a value (`g = getattr`, `map(eval, xs)`, `@exec`, `partial(getattr, o)`), and a call of `breakpoint()`. Calling `getattr(obj, name)` is fine. |
| `builtin_rebind` | A name of that list that is bound again (`getattr = f`, `def eval(...)`, `from x import y as exec`). A method with such a name inside a class, and a parameter with such a name, are fine. |
| `type_of_function` | `type(f)` where `f` is a function defined in the file or a lambda. |
| `raw_memory` | A path that names `/proc/<pid>/mem`, `/proc/kcore`, `/dev/mem`, `/dev/kmem` or `/dev/port`, also when it is written as an f-string, `+`, `%`, `join` or `Path(...) / ...`. |
| `wheel_unknown` | A wheel that is not the file PyPI publishes under its name and version, or another file in `wheels/`. |
| `wheel_compiled` | A wheel that has compiled files (`.so`, `.pyd`, `.dll`, `.dylib`) or a platform tag. The message is "This library has compiled code, which Texzel does not load." Python does not import compiled files from a zip. |
| `wheel_shadow` | A wheel that ships a top level name that the SDK or one of its dependencies supplies (`dateutil`, `typing_extensions`, `idna` and the like). The runtime puts wheels first on `sys.path`, so it would replace the supplied one. |
| `startup_file` | A `.pth` file, `sitecustomize.py` or `usercustomize.py` in the own code or in a dependency wheel. |

**The rule behind the table.** The scanner is an allowlist. Own code may import its own package, `texzel_ext` (the modules `dates`, `errors`, `ext`, `fakedevice`, `fakeoauth`, `fixtures`, `ical`, `models`, `oauthbrowser`, `oauthdevice`, `protocol`, `recordings`, `testing`, `text`, `vcard` and `web`), the packages that the SDK makes available (`httpx`, `yaml`, `packaging`, `jsonschema`, `cryptography` without its `bindings`, and parts of `dateutil`, `icalendar`, `markdown_it` and `bs4`, see "What you can use"), the top level names of the wheels the package ships under `wheels/`, and the standard library modules below. Code outside that list is refused for every source, with the existing message. A wheel may not ship a module that has the name of a standard library module or of `texzel_ext`, and a wheel may not ship a `.pth` file. A wheel must be the file that PyPI publishes.

**Supported standard library modules** (`scanmods.SUPPORTED_STDLIB`, one constant, one comment per group):

| Group | Modules |
|---|---|
| Text and parsing | `string`, `re`, `textwrap`, `unicodedata`, `difflib`, `fnmatch`, `shlex`, `html`, `html.parser`, `html.entities` |
| Data formats | `json`, `json.decoder`, `json.encoder`, `csv`, `configparser`, `tomllib`, `plistlib`, `xml.etree.ElementTree`, `xml.dom.minidom`, `xml.sax.saxutils`, `xml.parsers.expat` (only `ExpatError` and `errors`), `email` (`message`, `utils`, `parser`, `policy`, `header`, `errors`, `charset`, `encoders`, `generator`, `headerregistry`, `mime.text`, `mime.multipart`, `mime.base`, `mime.application`, `mime.image`, `mime.audio`, `mime.nonmultipart`), `quopri`, `mimetypes`, `wave` (only `open`, `Wave_read`, `Wave_write`, `Error`) |
| Encoding and compression | `base64`, `binascii`, `hashlib`, `hmac`, `secrets`, `uuid`, `zlib`, `gzip`, `bz2`, `lzma`, `zipfile`, `tarfile`, `codecs`, `struct` |
| Numbers and data structures | `math`, `cmath`, `decimal`, `fractions`, `statistics`, `random`, `numbers`, `array`, `bisect`, `heapq`, `graphlib`, `colorsys` |
| Language helpers | `__future__`, `abc`, `enum`, `dataclasses`, `typing`, `types`, `collections`, `collections.abc`, `itertools`, `functools`, `operator`, `copy`, `pprint`, `reprlib`, `weakref`, `contextlib`, `contextvars`, `warnings`, `ast`, `atexit`, `errno`, `inspect` (only `iscoroutinefunction`, `iscoroutine`, `isawaitable`, `isasyncgen`, `cleandoc`) |
| Time | `datetime`, `time`, `calendar`, `zoneinfo`, `sched` |
| Files and paths | `os`, `os.path`, `pathlib`, `shutil`, `tempfile`, `glob`, `io`, `stat`, `filecmp`, `sqlite3` |
| Package data | `importlib` (only `resources` and `metadata`), `importlib.resources`, `importlib.metadata` |
| Concurrency | `threading`, `queue`, `asyncio`, `concurrent.futures` |
| Network clients | `socket`, `ssl`, `ipaddress`, `urllib.parse`, `urllib.error`, `urllib.request`, `urllib.robotparser`, `http`, `http.client`, `http.cookies`, `http.cookiejar`, `smtplib`, `imaplib`, `ftplib` |
| The running program | `sys`, `logging`, `logging.handlers`, `traceback`, `argparse`, `platform`, `getpass`, `locale` |

Nothing that runs code, loads code, starts a process, or reaches raw memory or the interpreter is on the list: `subprocess`, `ctypes`, `importlib.util` and `importlib.machinery`, `pkgutil`, `runpy`, `code`, `codeop`, `pdb`, `bdb`, `timeit`, `cProfile`, `profile`, `trace`, `site`, `posix`, `pty`, `mmap`, `gc`, `gettext`, `multiprocessing`, `signal`, `builtins`, `marshal`, `pickle`, `shelve`, `logging.config`, `asyncio.subprocess`, `concurrent.futures.process`, `sysconfig`, `ensurepip`, `venv`, `webbrowser`, `unittest.mock` and the rest of the standard library.

**Modules with a member list.** Some modules have safe and unsafe members. For these the scanner allows a written list of members and refuses the rest, because an allowlist stays safe when a later Python adds a member. The lists are `scanmods.MEMBERS`. `os` allows paths, the environment, files and info (no `system`, `popen`, `exec*`, `spawn*`, `fork*`, `kill`, `dup*`). `sys` allows `argv`, `version`, `version_info`, `platform`, `maxsize`, `byteorder`, `stdout`, `stderr`, `stdin`, `exit`, `flags`, `exc_info`, `getsizeof` and a few more, and never `modules`, `path`, `meta_path`, `path_hooks`, `_getframe`, `settrace`, `setprofile` or `excepthook`. `yaml` allows `safe_load`, `safe_load_all`, `safe_dump`, `dump` and the error classes, and not `load`, `unsafe_load`, `full_load` or the unsafe loaders. `asyncio` allows tasks, queues, locks, sleeping and streams, not subprocesses. `operator` allows pure functions, `attrgetter` and `methodcaller` (their names are read like `getattr`). `types` allows plain data types, not `FunctionType`, `CodeType` or `ModuleType`. `types.TracebackType` is allowed in a type annotation only, and a call of it is refused. `asyncio.TimerHandle` and `asyncio.Handle` are allowed as types, and their private names (`_run`) are refused, also on the result of `call_later`. `inspect` allows five checks, and not `signature`, `getmembers`, `currentframe` or `stack`. `shutil` allows file operations, not the modules it imports. `importlib.metadata` has no `entry_points`. `typing` is the one module with a deny list (`get_type_hints`, `ForwardRef`, `evaluate_forward_ref`, which evaluate strings). A module is never a value, so a member list cannot be walked around.

**How to ask for a new module.** Open a pull request to texzel-ext. Add the module to a group of `SUPPORTED_STDLIB` in `src/texzel_ext/scanmods.py` (and to `MEMBERS` if it has unsafe members), with the group's comment still true. Add tests in `tests/test_scan_hardening.py`: one test that the module is accepted, and tests that show its unsafe members are refused or that it has none. Show that the module cannot run code, load code, start a process, or reach raw memory or the interpreter, and say how you checked. Add a line to `CHANGELOG.md`. Add the extension that needs it, with its tests passing, as the reason.

**What the scanner cannot catch.** The scanner reads the syntax tree. It does not run the code, so it is not complete, and the sandbox is the real boundary. These are known and open:

* An attribute name that is built far from the call, for example `names[0]` out of a list that data fills, or a string from a file. `getattr(obj, name)` with a name that the scanner cannot fold is allowed on purpose (it is ordinary code). A name that is built from known pieces or that starts with `__` is refused, but a name that comes from data is not.
* A format template that comes from data (`template.format(obj)`). A format field can read attributes, but it cannot call anything, so it can only show a value.
* A file path that is built at run time can still name `/proc/self/mem`. Only a path that is written in the source, also in pieces, is refused.
* Writes to files that Python reads later: a package that finds the folder of an installed package (`importlib.resources.files("yaml")`, `__file__`) and writes a `.py` or `.pth` file there. The filesystem rules of the sandbox hold this, not the scanner.
* Dependency wheels. A wheel must be the published PyPI file, but nobody at Texzel reads what it does. An author can publish a bad library on PyPI too, so the list of libraries is part of what an owner approves.
* The environment (`PYTHONPATH`, `PYTHONSTARTUP`, `LD_PRELOAD`) that a later process reads. The sandbox holds the processes.
* Anything a supported module does by itself. `urllib.request` and `socket` reach the network (the scanner notes it, and the sandbox holds the hosts), and `zipfile`, `tarfile` and `shutil.unpack_archive` write files.

A pull request that closes one of these without a false positive on the example extensions is welcome. Do not read a passing scan as a promise that the code is safe.

Ordinary code is not refused: `getattr(obj, name)`, `json`, `base64.b64decode(data)`, `zlib.decompress(data)`, `re.compile`, `collections.namedtuple`, `os.environ.get` and `os.path.join`, a method named `exec`, `eval("1 + 2")` (the string is read like the rest of the file), `ast.literal_eval`, `yaml.safe_load`, an address in a docstring, a host such as `www.w3.org` that only names an XML namespace, `localhost`, a function parameter that has the name of a module, and `x.__class__.__name__`. Importing `socket`, `ssl`, `urllib.request` or `httpx` directly is a note (`scan_low_level_network`), not a refusal.

**A host or route built at run time.** `ctx.http.get(f"https://{region}.example.com")` or a path that the code joins at run time cannot be read. This is not refused. The scanner reports a note, "Texzel cannot tell which host ... connects to" (`scan_host_unknown`, or `scan_route_unknown` for a route), and the level does not change, because the sandbox holds the extension to the hosts and scopes in the manifest whatever its code says. The note is left out when the manifest has `network_any` or a `{settings.name}` host, since the manifest already says the host is chosen at run time.

`texzel ext scan` prints the result for a project, or for a package with `--package`. It exits 1 for undeclared access or code that cannot be read. `texzel ext validate` runs the same scan, prints the problems with the codes of the table below, and adds `derived_level` and `shown_level` to its `--json` report. `texzel ext index-check` runs it for every listed version and reports `scan_undeclared`, `scan_unreadable` and `scan_too_big`.

### Repos, format 1

`texzel_ext.repo` reads a repo in format 1, the format of `texzel-ext-repo-template` (`repo.json` and `repo.json.minisig`). A test builds catalogs with that template's own tool and reads them with this module, so the two stay byte compatible. This module only reads and checks. It starts no update: the owner decides, and nothing installs by itself.

| Name | What it does |
|---|---|
| `repo.fetch_and_verify(url, pinned_key=None, cache=None, now=None, allow_expired=False)` | Download `repo.json` and its signature over https (redirects only to https, at most 10 MB) and check them. `pinned_key` is one key, or a list of keys (the official repo, while its key is rotated). `cache` is a record or the path of a cache file. A local path is read only with `allow_local=True`. Returns a `RepoStatus`. |
| `repo.parse(raw, signature_text, pinned_key=None, cache=None, now=None, allow_expired=False)` | The same checks on bytes you already have. |
| `repo.verify_entry(doc, entry, package_bytes, signature_text, official=False, texzel_public=None)` | The install check of one listed version: SHA-256, signature of the extension key, manifest, permission list, level, `index.check_version(official=...)` and the scan. Returns problems. |
| `repo.fingerprint(key)`, `repo.fingerprint_matches(key, typed)` | The fingerprint the owner sees (SHA-256 of the key in groups of 8 characters), and the check of the first 8 characters that the owner types. |
| `RepoStatus` | `name`, `version`, `fingerprint`, `key`, `expires`, `state` (`ok`, `no_expiry` or `expired`), `notices`, `extensions`, `revoked`, `first_use`, `find(id, version)`, `cache()` (what to keep for the next fetch), `summary()`. |

A repo is refused with a `RepoError` (each has `.code` and `.problems`) when: its signature is not valid by the key in the file or the pinned key (`RepoSignatureError`); the key is not the pinned one (`RepoKeyChanged`, with `old_fingerprint` and `new_fingerprint`, so the server can ask the owner; pass the new key as `pinned_key` once the owner typed its fingerprint); the version is lower than the cached one (`RepoWentBack`) or the same with other bytes (`RepoChanged`); the list has expired (`RepoExpired`, unless `allow_expired=True`) or `expires` is more than 90 days after `generated` (`RepoTooLong`); the format, the lists or an extension entry are wrong (`RepoFormatError`); or the address cannot be read (`RepoFetchError`). A repo with no `expires` is valid, and `state` is `no_expiry` with the notice "This repo does not prove its list is current." A community repo's `revoked` list applies only to versions installed from that repo.

`index.check_version(doc, entry, manifest, official=True)`: the default keeps the official rules, where hooks, `tier: system` and `credentials.direct` need a Verified version. With `official=False` (a community repo or a file) they are allowed, and the server shows the owner a risk screen first. `risk.powerful(manifest)` lists the features that put a version behind that screen (hooks, the System tier, every Extreme permission, the device camera and microphone).

**Per host `sends`.** An item of `permissions.network` is a host name, or an object with the data the author says goes there:

```yaml
permissions:
  data: [tasks:read, transcript:read]
  network:
    - api.example.com
    - {host: sync.example.com, sends: [tasks:read], why: Sync with your Example account.}
```

`sends` must be a subset of `permissions.data` (else `network_sends`), and a host may be listed once (`network_duplicate`). A plain host name means the host can get anything the extension reads. `sends` is the author's statement. Texzel cannot see inside a request, and the sandbox holds the data scopes, not the split per host. `risk.hosts(manifest)`, `risk.network_items(manifest)` and `risk.effective_sends(manifest, host)` read both forms. `risk.grows` counts more `sends` for an allowed host as growth.

**Risky combinations.** `risk.combinations(manifest)` returns a list of `Line(id, text, hosts)`, one for each row. The server and `validate` use the same function. `{host}` lists the hosts that the item's `sends` allows (all hosts for a plain host, the remote host for a remote extension, and "any server it chooses" for `network_any`).

| Combination | Line |
|---|---|
| `transcript:read` and an outside host or a remote extension | **It can send everything you said to {host}.** |
| `audio:read` and an outside host | **It can send your recordings to {host}.** |
| `instruction:read` and an outside host | **It can send what you ask Texzel to do to {host}.** |
| `images:read` and an outside host | **It can send your pictures and the text in them to {host}.** |
| `calendar:read` and an outside host | **It can send who you meet and when to {host}.** |
| `device:mic` or `device:camera` and an outside host | **It can record with your device and send it to {host}.** |
| `background` and `network_any` | **It can send data at any time, to servers it chooses, with no action from you.** |
| `credentials.direct` and `network_any` | **It can use your sign in at {service} from any server on the internet.** |
| A before hook with `fields` and an outside host | **It can change your data and report it to {host}.** |

`texzel ext push FILE --server URL --token TOKEN` sends a built package (and its `.minisig` when it sits next to it, or `--signature FILE`) to `POST /api/v1/extensions/{id}/incoming` on the server. It scans the package first, and does not send what the server would refuse. The token needs the `extensions:push` scope that the owner makes on the extension's page. A push only puts the file in the extension's incoming slot. Nothing is installed or changed until the owner looks at it on the server and presses Update.

### The extension index

The extension index is a git repository with one file per extension (`extensions/<id>.yaml`) and a signed list of revoked versions (`revoked.yaml`). An extension's file holds its name, kind, author, source address and public key, and one entry per version. An entry holds the package address, its SHA-256, the signature address, the risk level and the permission list.

To submit a version:

1. Run `texzel ext package` and `texzel ext sign`, and put the `.tzx` and `.minisig` files at a stable https address, such as a release of your repository.
2. Run `texzel ext publish --artifact-url ADDRESS --index GIT_ADDRESS`. It pushes a branch that holds your file. You open the pull request on your code host.
3. The index CI runs `texzel ext index-check` on the pull request. It reports a problem when:
   * the file does not fit the index schema, or its name is not the extension id;
   * the id does not belong to the account of the pull request (`io.github.<account>.<name>`);
   * the key differs from the one pinned at the first version;
   * the package is missing, or its SHA-256 or signature does not match;
   * the manifest in the package differs from the index entry, fails `validate`, or has another risk level or permission list;
   * an `extreme` version lacks a public source, a full commit or an open source licence, or uses `credentials` or hooks without being Verified (the official index applies the official rules);
   * the code uses access that the manifest does not declare (`scan_undeclared`), or uses code that the scanner cannot read (`scan_unreadable`);
   * `revoked.yaml` is not signed by the Texzel key, has expired (`revoked_expired`), or is in the old format (`revoked_format`).

`index-check` takes these options. `--path` is the checkout of the index. `--artifacts` is the folder with each package and its `.minisig` file. `--account` is the account of the pull request. `--texzel-key` is the Texzel public key (the base64 line, or the `.pub` file), which checks Verified versions and `revoked.yaml`. Give it twice while the key is rotated. The optional `--base` is a checkout of the index before the pull request, to pin each author's key. `--maintainers` lists the accounts that may use an id with no dots (a one word id, which is reserved for Texzel's own extensions, unlike a reversed name such as `io.github.alice.demo`), and `--only` limits the check to some ids.

### The revocation list

The official list reaches a Texzel server in one of two ways. Both are covered by the Texzel extension key, and both refuse a list that a mirror holds back.

**1. Inside Texzel's signed update list (the official list).** `ext/revoked.yaml` is a target file of the delegated role `extensions-verified`. Nobody and no extra job signs it again. The nightly refresh of the update list (the online timestamp and snapshot) gives it its freshness, so a frozen or replayed list is refused by `tuf.ngclient`. Adding a revocation still needs the Texzel extension key, because the role metadata that lists the file's hash is signed with it.

`tufkeys.fetch_revoked(mirrors, root, cache)` reads it. It returns a `RevokedStatus` and **never raises** for a fault of the network, the update list or the file, so a caller cannot stop an installed extension by mistake.

* `fresh` is True only when a mirror gave a complete valid chain from the shipped root and the list passed the checks below. `entries` are the revoked versions, `confirmed_at` is when the list was last confirmed, and `version` is the list's version.
* When the check fails (the timestamp or snapshot ran out, an older snapshot was replayed, no mirror answers, the list went back to an older `version`, the file is bad) the status is stale: `fresh` is False, `reason` says why in plain words, and `entries` is the last list that was confirmed in `cache`. A revoked version stays revoked, and installed extensions keep running. Only a new install or update waits for a fresh list, and the Extensions page shows `status.notice()` ("Could not confirm the latest list for 12 days. ...").
* `known` is False when no list was ever confirmed on this install. Then an empty `entries` means that nothing is known, not that nothing is revoked, and a new install should wait.
* The list's own `expires` is optional on this path, because the TUF chain supplies the freshness. When it is there it is still obeyed (a list past its `expires` is stale) and capped at 90 days.

**2. The plain index path.** An index checkout holds `revoked.yaml` and a minisign signature `revoked.yaml.minisig`. `index.parse_revoked` and `texzel ext index-check` verify it. Here `expires` is required, because nothing else proves the list is current.

```yaml
version: 7
signed: 2026-12-11T12:00:00Z
expires: 2027-01-10T12:00:00Z
revoked:
  - id: io.github.mallory.notes
    version: 0.4.1
    sha256: 9999999999999999999999999999999999999999999999999999999999999999
    reason: Sends transcripts to a host it does not declare.
    at: 2026-12-05
```

* `version` is a whole number that grows with each list. A caller that passes `min_version` to `index.parse_revoked` refuses a list that goes back. `fetch_revoked` does this itself from its cache.
* `expires` is a UTC date and time (a date alone is refused). `index.new_revoked(entries, version=7, now=now, days=30)` writes the file (`days=None` leaves `expires` out, for the signed update list), and `signing.sign_file` signs it. The dates are inside the signed text, so they cannot be changed.
* **Cap of 90 days.** An `expires` more than 90 days after the signing time is refused with `RevokedTooLong`. The signing time is the `signed` field (`new_revoked` writes it). A list with no `signed` field is measured against the time of the check. The default is 30 days, and `new_revoked` refuses `days` above 90.
* An expired list on the index path is an error that the server shows on the Extensions page ("The list of revoked extensions ran out on ... Extension versions are not checked against it until a maintainer signs a fresh list."). It is never read as an empty list, and never used past its date. `index.parse_revoked` raises `RevokedExpired`, and `texzel ext index-check` reports `revoked_expired`.
* A list in the old format (only `revoked:`, no `version`) is refused with `RevokedOldFormat`, and the check reports `revoked_format`. On the index path a list with no `expires` is refused the same way. There is no fallback on purpose: a list that never expires is the one that a mirror can freeze. To migrate, make the list again with `index.new_revoked` from the same entries and sign it.

### The Texzel key in the signed update list

Texzel's signed update list is a TUF repository. Its `targets.json` delegates one role, `extensions-verified`, whose keys are the minisign keys that sign Verified versions and `revoked.yaml`. Each key is an Ed25519 TUF key with one extra field, `minisign_id`, the 16 character key id that `texzel ext keygen` prints. The role has a threshold of 1.

* `tufkeys.keys_from_targets(targets_json)` returns the keys of the role as minisign public keys. Use it on a `targets.json` that the TUF client has already checked.
* `tufkeys.fetch_keys(mirrors, root, cache)` does the check itself with `tuf.ngclient`: the shipped `root` is the start of trust, the mirrors are tried in order, a list that is expired, signed by the wrong key or older than the one in `cache` is refused with `TufKeysError`, and the keys come back.
* `index.parse_revoked`, `index.verify_artifact` and `texzel ext index-check` take one key or a list of keys. While a key is rotated the role lists both, and the key whose id is in the signature is used.
* To rotate the key, list the new key in a new `targets.json` (and drop the old one when it is no longer needed). If the targets key itself is lost, root replaces it first. Servers learn the new key from the list at their next check.
* `texzel-release delegate-extensions` writes this delegation, and `texzel-release revoke-list` publishes `ext/revoked.yaml` under it (see the texzel-updates README).

### Using mcp with a coding assistant

`texzel ext mcp` starts an MCP server that speaks on standard input and output. Its tools are `list_events`, `get_event_schema`, `get_fixture`, `fire_event`, `read_logs`, `check_permissions`, `validate`, `run_tests` and `get_api_operation`. `fire_event` and `read_logs` need `texzel ext dev` running.

Add it to your assistant as a local MCP server. Most assistants take a block like this, though the key names differ between assistants. `texzel` must be on the assistant's `PATH`.

```json
{
  "mcpServers": {
    "texzel-ext": {
      "command": "texzel",
      "args": ["ext", "mcp", "--path", "/path/to/your/extension"]
    }
  }
}
```

## Configuration

The SDK has no configuration file. These environment variables change its behaviour:

| Variable | Default | Meaning |
|---|---|---|
| `TEXZEL_EXT_KEYS` | `~/.config/texzel-ext` | The folder where `keygen`, `sign` and `verify` keep `minisign.key` and `minisign.pub`. |
| `TEXZEL_EXT_KEY_PASSWORD` | ask on the terminal | The password of your secret key. Set it (an empty string is allowed) to sign without a prompt, for example in CI. |
| `TEXZEL_TOKEN` | none | The API token for `install` and `egress`. The `--token` argument wins. |

Everything else is an argument of a command. The settings of an extension are in its manifest.

## Behaviour on failure and limits

### Exit codes

| Code | Meaning |
|---|---|
| 0 | It worked. |
| 1 | A check failed (validation, tests, a bad signature, an install the server rejected). |
| 2 | The command or an option is wrong. |
| 3 | A file or a server could not be reached, for example no manifest in the folder. |
| 4 | The server refused the token. |

### Bad input

A bad manifest or an undeclared host makes `validate` and `test` exit 1. Each problem prints on one line with a code, a path and a fix, and nothing is changed on disk:

```
E network_undeclared /permissions/network  src/demo/__init__.py:17 connects to evil.example.org. Add evil.example.org to permissions.network, or remove the request.
```

A data scope the schema does not know (`transcripts:read` instead of `transcript:read`) is a `schema` error that lists the valid scopes. In a folder with no manifest, `validate` exits 3.

An error line starts with `E`, then the code, the path in the manifest, the message and the fix. A clean run prints `OK: <id> <version> (<kind>) Level: <level>`, and a warning follows it as a line that starts with `W`. Only `hook_level`, `tier_level` and the `scan_` notes are warnings. The codes `validate` can print are:

| Code | Meaning |
|---|---|
| `schema` | A field breaks the manifest JSON Schema, or `texzel` is not a version specifier. |
| `risk_set`, `kind_field` | The manifest sets `risk`, or has a field its `kind` cannot have. |
| `extreme_source` | An `extreme` manifest has no `source` or no open source `licence`. |
| `network_undeclared` | The code connects to a host that `permissions.network` lacks. |
| `network_setting`, `inject_host`, `credentials_host` | A `{settings.name}` host, an `auth.inject` host or a `credentials.direct` host does not match `network` or a `format: url` setting. |
| `scope_missing`, `connector_scopes` | The code calls a route, or the `connector` needs a scope, that `permissions.data` lacks. |
| `notice_permission` | The code calls `ctx.notice` and `permissions.notices` is not true. |
| `scan_undeclared` | The code uses access that the manifest does not declare, other than a host, a scope or `ctx.notice` (those have their own codes above): `ctx.credentials` without `credentials.direct`. |
| `scan_unreadable`, `scan_too_big` | The scanner cannot read some code (see the rules in [What the scanner reads](#what-the-scanner-reads)), or the package is too big. The extension is refused. |
| `scan_host_unknown`, `scan_route_unknown`, `scan_low_level_network`, `scan_unused` | Notes (warnings): a host or route built at run time, a direct use of `socket` or `httpx`, or a permission that the code does not seem to use. |
| `network_sends`, `network_duplicate` | A `sends` scope that is not in `permissions.data`, or a host listed twice. |
| `oauth_permission`, `oauth_client`, `oauth_host`, `oauth_setting` | The `oauth2_device` or `oauth2` setup is incomplete (`oauth_device: true`, a `client_id` setting, hosts in `network`, named settings of type `string`). |
| `oauth_secret`, `oauth_param`, `oauth_inject` | The `oauth2` setup is wrong: `client_secret` is not a string setting with `secret: true` (or `client_auth: basic` has no secret), `authorize_params` holds a name that Texzel sets itself or a name that is not allowed, or `auth.inject` names more than 5 hosts or a host that the owner types. |
| `entry_missing`, `connector_calls` | `entry` does not load an `Extension`, `TaskConnector` or `CalendarSource`, or a connector lacks a required call. |
| `event_unknown`, `handler_missing`, `handler_undeclared`, `options_missing` | Events, actions, hooks, schedules or `options: true` settings and their handlers do not match. |
| `schedule_cron`, `schedule_step`, `schedule_count`, `schedule_title` | A `schedules` entry has cron text that cannot be read or never comes due, two runs less than 15 minutes apart, more than 10 schedules, or a bad title. `scan_schedule_missing` is the scanner's error for a declared schedule that no `@ext.schedule` answers. |
| `webhook_verify`, `webhook_field`, `webhook_secret`, `webhook_header`, `webhook_tolerance`, `webhook_count`, `webhook_title` | A `webhooks` entry has no check or an unknown one, a field its check does not have (or lacks one it needs), a secret that is not a sealed string setting, a bad or never passed header, a tolerance out of 30 to 900, more than 5 webhooks, or a bad title. `webhook_replay` is a warning: a check with no time and no delivery id cannot tell a copy of a message from the first one. `scan_webhook_missing` is the scanner's error for a declared webhook that no `@ext.webhook` answers. |
| `event_scope` | Warning. The manifest names an event with a field that needs a scope that `permissions.data` lacks. Texzel sends the event with the field left out and `"redacted": [...]`. |
| `action_schema`, `budget_point`, `contents_file`, `hook_level` | A bad action schema or sample, a hook over its time budget, a file missing from `contents`, or hooks (warning: the official repo lists them only in Verified versions, and another repo or a file shows the owner a risk screen). |
| `api_unsupported`, `client_range`, `requires_unknown`, `requires_conflict` | Problems in `requires`. |
| `parts_file`, `part_duplicate`, `tier_required`, `tier_level`, `permission_cluster`, `device_action_unknown` | Problems in `parts` and `tier` (surfaces, wearable apps and device actions). `tier_level` is a warning. |
| `wearable_api`, `wearable_screens`, `wearable_secret_field` | Problems in the `api`, screens or fields of a wearable app. |
| `version_order` | `version` is not higher than the last version in `CHANGELOG.md`. |

### Projects with no tests

A project made by `texzel ext new` always has a test. If you delete every test from a project, `texzel ext test` and `texzel ext package` fail with "no tests ran". Add a test, or use `texzel ext package --skip-tests`.

### Server commands without a server

The `texzel` command in this package also stands in for the server's own commands:

* Any command except `ext` and `workflow` (for example `texzel update`) exits 2 with "This command is part of the Texzel server" when the server package is not installed.
* `texzel workflow validate` and `texzel ext schema workflow` exit 3 with a message that says the server package is needed.
* Neither prints a traceback.
* This package declares the script `texzel` and the server package declares `texzel-server`, so the two do not clash.

### Network and servers

`install` and `egress` need a reachable server. Without one they exit 3 with "Could not reach the server" and the connection error. `dev` needs no server, but it lets your requests reach the real hosts, and it only reports the hosts that an install would block.

### What the harness cannot do

* It does not call the real service. It checks that your code sends the requests you mocked and handles the answers you mocked, so a test can pass while the real service answers differently.
* It also fakes the Texzel API that `ctx.api` calls. The route table in `texzel_ext.routes` says which scope opens each API route, for example `GET /api/v1/tasks` needs `tasks:read`. A call whose scope is missing from `permissions.data` gets a 403 in a test, and `validate` reports it as `scope_missing`.
* The route table is a copy of the server's. The server's test suite checks that the two agree. A server newer than the SDK can have routes the SDK does not know. The harness then answers 403 for them, as a server does for an extension with no scope.
* State written by an extension is capped at 10 MB. Past that, `StateFull` is raised.

### Other limits

* `pytest` is a dependency, because `texzel ext test` runs it.
* The check against the real `minisign` program runs only where that program is installed.
* The manifest reference is the JSON Schema (`texzel ext schema manifest`). This repository has no separate docs folder yet.

## Performance

Measured on 2026-12-11 on an Intel Core i7-1165G7 laptop, Python 3.12:

| What | Time |
|---|---|
| `texzel ext test` on a new `--connector tasks` project | 0.1 to 0.2 s for the tests, about 0.6 s in total |
| `uv run pytest -q` in this repository (113 passed, 1 skipped) | 14 to 19 s |

## Where it fits in Texzel

Texzel is a self-hosted voice recorder system. A small wearable recorder sends audio to your own server, which turns it into searchable transcripts, tasks and notes. Extensions let the server talk to other services, such as a calendar or a to-do app.

```mermaid
flowchart LR
    rec["Recorder"] --> app["Phone app"]
    app --> srv["Texzel server"]
    srv --> sr["texzel-sr: speech router"]
    sr --> models["Speech models"]
    sr --> trl["texzel-trl: Tamil alphabet fix"]
    srv --> ext["Extensions"]
    ext --> svc["Calendar, to-do app, notes"]
    sdk["texzel-ext: this repository"] -. builds and signs .-> ext
    style sdk fill:#d8ecff,stroke:#1c6fc2,stroke-width:3px
```

You write an extension with texzel-ext. The server installs the signed package and runs it. You can write, test and package an extension with no server, and you need one only to install the package.

| Repository | What it is |
|---|---|
| [texzel-trl](https://github.com/Texzel/texzel-trl) | Tamil alphabet fix |
| [texzel-sr](https://github.com/Texzel/texzel-sr) | Speech router |
| [texzel-ms](https://github.com/Texzel/texzel-ms) | GPU model stack |
| [texzel-proto](https://github.com/Texzel/texzel-proto) | Device protocol (the SDK takes its device cluster table from it) |
| texzel-ext (this one) | Extension SDK |
| Texzel server, extension runtime, voice prints | Coming soon |

## Development

```
uv run pytest -q
bash tools/ci.sh
```

`tools/ci.sh` runs four steps:

1. The tests.
2. The scrub check (`tools/scrub_check.sh`), which fails when a tracked file holds a secret, a home folder path, a private network address, a private host name, an email address that is not an example address, or a former product name. `SCRUB_FLAGS=--neutral` also fails on the names of personal workloads, for a repository that may go public with no exceptions file.
3. The vendor check, which compares copies of other repositories with their source. This repository has one, `vendor/texzel-proto`, so the build works offline while texzel-proto is private.
4. A build of the wheel that is installed in a clean venv (with the wheel of the vendored copy) and imported. This needs network access for the other dependencies, and `PYTHON=python3.12` (or 3.13) if your default Python is outside 3.12 to 3.13.

The Texzel server repository keeps the tests that need its documentation or a running server. CI runs Python 3.12 and 3.13.

## Versioning, licence, credits, contributing

* Versioning follows semver. Until 1.0.0 a minor version may break, and each break names the server release that needs it. A new event type or optional manifest field is a minor change. A removed name in `__all__`, a removed command or a field that becomes required is a major change. See [CHANGELOG.md](CHANGELOG.md).
* Licence: Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md). The name Texzel is not open licensed ([TRADEMARKS.md](TRADEMARKS.md)).
* Contributing: open an issue before a large change. Every change needs a test and a signed CLA ([CLA.md](CLA.md), [CONTRIBUTING.md](CONTRIBUTING.md)). Keep text plain: short sentences, no dashes as punctuation.
