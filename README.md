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

* `texzel ext new` writes a project (manifest, code, tests, licence, release workflows) that passes `texzel ext validate`, `test` and `package` before you change anything. This holds for every project type `new` makes (see [What `new` makes](docs/first-extension.md#what-new-makes)). The `kind` field is explained under [Three kinds](docs/manifest.md#three-kinds).
* The validator checks the manifest against a JSON Schema, then checks your code against the manifest. A hostname in your source that is missing from `permissions.network` (the manifest's list of allowed hosts) is an error that names the file and line.
* Texzel works out the risk level (`safe`, `moderate` or `extreme`) from the permissions you ask for. A manifest that sets `risk` itself is an error.
* The test harness runs your handlers with no server and no network. You mock each host you call with `h.http.get(url).respond(...)` (see [The first test](docs/first-extension.md#the-first-test)). A request nobody mocked raises `UnexpectedRequest`. A request to a host outside `permissions.network` raises `BlockedHost`.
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

## Documentation

| Page | What is in it |
|---|---|
| [Your first extension](docs/first-extension.md) | What `texzel ext new` makes, the first test, and the dev command |
| [The manifest](docs/manifest.md) | `texzel-extension.yaml`, the three kinds, schedules and event scopes |
| [Python API](docs/python-api.md) | The functions, the test harness, and the packages an extension can use |
| [Commands](docs/commands.md) | Every command and setting, the exit codes, and use with a coding assistant |
| [The scanner](docs/scanner.md) | What the scanner reads, what it refuses, and what it cannot catch |
| [Repos, keys and revocation](docs/repos.md) | The repo format, the index, signing keys and revoked versions |
| [Failures and limits](docs/limits.md) | Bad input, servers that are down, the limits of the harness, and speed |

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
| [texzel-extensions](https://github.com/Texzel/texzel-extensions) | The official extensions, as examples of real code |
| Texzel server, extension runtime, voice prints | Coming soon |

## Development

```
uv run pytest -q
bash tools/ci.sh
```

`tools/ci.sh` runs four steps:

1. The tests.
2. The scrub check (`tools/scrub_check.sh`), which fails when a tracked file holds a secret, a home folder path, a private network address, a private host name, an email address that is not an example address, or a former product name. `SCRUB_FLAGS=--neutral` also fails on the names of personal workloads, for a repository that may go public with no exceptions file.
3. The vendor check, which compares copies of other repositories with their source. This repository has one, `vendor/texzel-proto`, so the build works offline.
4. A build of the wheel that is installed in a clean venv (with the wheel of the vendored copy) and imported. This needs network access for the other dependencies, and `PYTHON=python3.12` (or 3.13) if your default Python is outside 3.12 to 3.13.

The Texzel server repository keeps the tests that need its documentation or a running server. CI runs Python 3.12 and 3.13.

## Versioning, licence, credits, contributing

* Versioning follows semver. Until 1.0.0 a minor version may break, and each break names the server release that needs it. A new event type or optional manifest field is a minor change. A removed name in `__all__`, a removed command or a field that becomes required is a major change. See [CHANGELOG.md](CHANGELOG.md).
* Licence: Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [CREDITS.md](CREDITS.md). The name Texzel is not open licensed ([TRADEMARKS.md](TRADEMARKS.md)).
* Contributing: open an issue before a large change. Every change needs a test and a signed CLA ([CLA.md](CLA.md), [CONTRIBUTING.md](CONTRIBUTING.md)). Keep text plain: short sentences, no dashes as punctuation.
