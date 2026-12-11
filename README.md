# texzel-ext: extension SDK for Texzel

A Python SDK and command line tool to write, test, sign and package extensions for a Texzel server, on your own computer and without a server.

An extension adds one capability to a Texzel server, for example "send each confirmed task to my to-do app". A Texzel server (the self-hosted program that stores your recordings and runs extensions) checks an extension before it runs. It validates the manifest (`texzel-extension.yaml`, which lists the data the extension reads and the hosts it calls), checks the signed package, and the owner confirms each install. Writing these files by hand and learning about a mistake only when a server refuses the package is slow.

texzel-ext writes a working extension project for you and checks your code against its manifest. You test the handlers on a fake network, and it then builds the signed package. If you write extensions for Texzel, or want to see what one may do before you install it, this is the tool.

## Highlights

* `texzel ext new` writes a project (manifest, code, tests, licence, release workflows) that passes `texzel ext validate`, `test` and `package` before you change anything. This holds for every project type `new` makes (see [What `new` makes](#what-new-makes)). The `kind` field is explained under [Three kinds](#three-kinds).
* The validator checks the manifest against a JSON Schema, then checks your code against the manifest. A hostname in your source that is missing from `permissions.network` (the manifest's list of allowed hosts) is an error that names the file and line.
* Texzel works out the risk level (`safe`, `moderate` or `extreme`) from the permissions you ask for. A manifest that sets `risk` itself is an error.
* The test harness runs your handlers with no server and no network. You mock each host you call with `h.http.get(url).respond(...)` (see [The first test](#the-first-test)). A request nobody mocked raises `UnexpectedRequest`. A request to a host outside `permissions.network` raises `BlockedHost`.
* 240 event types ship with sample events (example event records for your tests). `texzel ext events` lists them. The test suite checks each sample against its JSON Schema.
* A package is deterministic: two builds of the same source give the same bytes. Signatures use the minisign file format.
* The built wheel (the installable package file) works with no Texzel server installed. This repository's own test (`tests/test_clean_install.py`) builds the wheel, installs it in a clean venv and runs `new`, `test` and `package`.

## Quick start

Python 3.12 or 3.13. The package declares `requires-python = ">=3.12,<3.14"`, so pip refuses Python 3.14. Install from the GitHub release tags, because neither package is on PyPI yet. texzel-ext needs texzel-proto (the device protocol), so name both:

```
pip install "texzel-proto @ git+https://github.com/Texzel/texzel-proto.git@v1.0.1" "texzel-ext @ git+https://github.com/Texzel/texzel-ext.git@v0.3.0"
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

The permissions that make a manifest `extreme` look like this. `credentials.direct` lists the hosts whose raw sign in tokens the extension may read (each host must also be in `network`, at most 5, and only Verified versions may use it, see [How a server trusts a signing key](#how-a-server-trusts-a-signing-key)). `limits` raises the memory above the default 256 MB (`memory_mb` from 257 to 1024) or gives more CPU (`cpu: high`). An `extreme` manifest also needs `source` and an open source `licence`.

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
| `events [TYPE]` | List the 240 event types and their samples. With a type: print a sample, or the schema (`--schema`), or the sample names (`--fixtures`). |
| `schema NAME` | Print `manifest`, `events` or `index`, the JSON Schemas that ship in the package. |
| `package` | Build `dist/<id>-<version>.tzx`. Options: `--out`, `--skip-tests`, `--wheels`. |
| `keygen`, `sign FILE`, `verify FILE` | Make a key pair, write `FILE.minisig`, check a signature and the `SHA256SUMS` file. |
| `publish --artifact-url URL` | Build your file for the public extension index. `--dry-run` prints it. With `--index GIT_ADDRESS` it clones the index, adds the file on a new branch and pushes the branch. See [The extension index](#the-extension-index). |
| `index-check` | Run the checks of the index CI on a checkout of the index. |
| `install SOURCE` | Send a package (a file or an https address) to a server with `--server` (the server's https address, such as `https://texzel.example.net`) and `--token`. The token must be a full access API token of that server. The server's quickstart says to make it under Settings > Security. The owner then confirms the install in the server's settings. |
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
   * an `extreme` version lacks a public source, a full commit or an open source licence, or uses `credentials` or hooks without being Verified;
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

An error line starts with `E`, then the code, the path in the manifest, the message and the fix. A clean run prints `OK: <id> <version> (<kind>) Level: <level>`, and a warning follows it as a line that starts with `W`. Only `hook_level` and `tier_level` are warnings. The codes `validate` can print are:

| Code | Meaning |
|---|---|
| `schema` | A field breaks the manifest JSON Schema, or `texzel` is not a version specifier. |
| `risk_set`, `kind_field` | The manifest sets `risk`, or has a field its `kind` cannot have. |
| `extreme_source` | An `extreme` manifest has no `source` or no open source `licence`. |
| `network_undeclared` | The code connects to a host that `permissions.network` lacks. |
| `network_setting`, `inject_host`, `credentials_host` | A `{settings.name}` host, an `auth.inject` host or a `credentials.direct` host does not match `network` or a `format: url` setting. |
| `scope_missing`, `connector_scopes` | The code calls a route, or the `connector` needs a scope, that `permissions.data` lacks. |
| `notice_permission` | The code calls `ctx.notice` and `permissions.notices` is not true. |
| `oauth_permission`, `oauth_client`, `oauth_host`, `oauth_setting` | The `oauth2_device` setup is incomplete (`oauth_device: true`, a `client_id` setting, hosts in `network`, named settings of type `string`). |
| `entry_missing`, `connector_calls` | `entry` does not load an `Extension`, `TaskConnector` or `CalendarSource`, or a connector lacks a required call. |
| `event_unknown`, `handler_missing`, `handler_undeclared`, `options_missing` | Events, actions, hooks or `options: true` settings and their handlers do not match. |
| `action_schema`, `budget_point`, `contents_file`, `hook_level` | A bad action schema or sample, a hook over its time budget, a file missing from `contents`, or hooks outside a Verified version (warning). |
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
