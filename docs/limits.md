# Failures and limits

## Bad input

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
| `scan_unreadable`, `scan_too_big` | The scanner cannot read some code (see the rules in [What the scanner reads](scanner.md#what-the-scanner-reads)), or the package is too big. The extension is refused. |
| `scan_host_unknown`, `scan_route_unknown`, `scan_low_level_network`, `scan_unused` | Notes (warnings): a host or route built at run time, a direct use of `socket` or `httpx`, or a permission that the code does not seem to use. |
| `network_sends`, `network_duplicate` | A `sends` scope that is not in `permissions.data`, or a host listed twice. |
| `oauth_permission`, `oauth_client`, `oauth_host`, `oauth_setting` | The `oauth2_device` or `oauth2` setup is incomplete (`oauth_device: true`, a `client_id` setting, hosts in `network`, named settings of type `string`). |
| `oauth_secret`, `oauth_param`, `oauth_inject` | The `oauth2` setup is wrong: `client_secret` is not a string setting with `secret: true` (or `client_auth: basic` has no secret), `authorize_params` holds a name that Texzel sets itself or a name that is not allowed, or `auth.inject` names more than 5 hosts or a host that the owner types. |
| `entry_missing`, `connector_calls` | `entry` does not load an `Extension`, `TaskConnector` or `CalendarSource`, or a connector lacks a required call. |
| `event_unknown`, `handler_missing`, `handler_undeclared`, `options_missing` | Events, actions, hooks, schedules or `options: true` settings and their handlers do not match. |
| `schedule_cron`, `schedule_step`, `schedule_count`, `schedule_title` | A `schedules` entry has cron text that cannot be read or never comes due, two runs less than 15 minutes apart, more than 10 schedules, or a bad title. `scan_schedule_missing` is the scanner's error for a declared schedule that no `@ext.schedule` answers. |
| `webhook_verify`, `webhook_field`, `webhook_secret`, `webhook_header`, `webhook_tolerance`, `webhook_count`, `webhook_title` | A `webhooks` entry has no check or an unknown one, a field its check does not have (or lacks one it needs), a secret that is not a sealed string setting, a bad or never passed header, a tolerance out of 30 to 900, more than 5 webhooks, or a bad title. `webhook_replay` is a warning: a check with no time and no delivery id cannot tell a copy of a message from the first one. `scan_webhook_missing` is the scanner's error for a declared webhook that no `@ext.webhook` answers. |
| `event_scope` | Warning. The manifest names an event with a field that needs a scope that `permissions.data` lacks. Texzel sends the event with the field left out and `"redacted": [...]`. |
| `action_schema`, `budget_point`, `contents_file`, `hook_level` | A bad action schema or sample, a hook over its time budget, a file missing from `contents`, or hooks (warning: the official repo lists them only in Verified versions, and from another repo or a file the server installs the extension with its hooks off). |
| `api_unsupported`, `client_range`, `requires_unknown`, `requires_conflict` | Problems in `requires`. |
| `parts_file`, `part_duplicate`, `tier_required`, `tier_level`, `permission_cluster`, `device_action_unknown` | Problems in `parts` and `tier` (surfaces, wearable apps and device actions). `tier_level` is a warning. |
| `wearable_api`, `wearable_screens`, `wearable_secret_field` | Problems in the `api`, screens or fields of a wearable app. |
| `version_order` | `version` is not higher than the last version in `CHANGELOG.md`. |

## Projects with no tests

A project made by `texzel ext new` always has a test. If you delete every test from a project, `texzel ext test` and `texzel ext package` fail with "no tests ran". Add a test, or use `texzel ext package --skip-tests`.

## Server commands without a server

The `texzel` command in this package also stands in for the server's own commands:

* Any command except `ext` and `workflow` (for example `texzel update`) exits 2 with "This command is part of the Texzel server" when the server package is not installed.
* `texzel workflow validate` and `texzel ext schema workflow` exit 3 with a message that says the server package is needed.
* Neither prints a traceback.
* This package declares the script `texzel` and the server package declares `texzel-server`, so the two do not clash.

## Network and servers

`install` and `egress` need a reachable server. Without one they exit 3 with "Could not reach the server" and the connection error. `dev` needs no server, but it lets your requests reach the real hosts, and it only reports the hosts that an install would block.

## What the harness cannot do

* It does not call the real service. It checks that your code sends the requests you mocked and handles the answers you mocked, so a test can pass while the real service answers differently.
* It also fakes the Texzel API that `ctx.api` calls. The route table in `texzel_ext.routes` says which scope opens each API route, for example `GET /api/v1/tasks` needs `tasks:read`. A call whose scope is missing from `permissions.data` gets a 403 in a test, and `validate` reports it as `scope_missing`.
* The route table is a copy of the server's. The server's test suite checks that the two agree. A server newer than the SDK can have routes the SDK does not know. The harness then answers 403 for them, as a server does for an extension with no scope.
* State written by an extension is capped at 10 MB. Past that, `StateFull` is raised.

## Other limits

* `pytest` is a dependency, because `texzel ext test` runs it.
* The check against the real `minisign` program runs only where that program is installed.
* The manifest reference is the JSON Schema (`texzel ext schema manifest`). This repository has no separate docs folder yet.

## Performance

Measured on 2026-12-11 on an Intel Core i7-1165G7 laptop, Python 3.12:

| What | Time |
|---|---|
| `texzel ext test` on a new `--connector tasks` project | 0.1 to 0.2 s for the tests, about 0.6 s in total |
| `uv run pytest -q` in this repository (113 passed, 1 skipped) | 14 to 19 s |
