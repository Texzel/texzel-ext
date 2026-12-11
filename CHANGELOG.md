# Changelog

This project follows semantic versioning. A `0.x` version may still break between minor versions. Until 1.0.0, each breaking change names the Texzel server release that needs it.

A new event type or a new optional manifest field is a minor change. A removed name in `texzel_ext.__all__`, a removed command or a manifest field that becomes required is a major change.

## 0.3.0 (11/12/2026)

A minor version, but a breaking change for anyone who signs `revoked.yaml`, see below. The Texzel server release that vendors it must show an expired list on the Extensions page (WP-UPD3 and the server side of WP-UPD13).

* Breaking: `revoked.yaml` has two new required fields, `version` (a whole number that grows) and `expires` (a UTC date and time). `index.parse_revoked` raises `RevokedExpired` for a list past its `expires`. It never returns an empty list for an expired one. A list in the old format (only `revoked:`) is refused with `RevokedOldFormat` and a message that says how to migrate. There is no fallback, because a list that never expires cannot stop a freeze. `parse_revoked` also takes `now` (for tests) and `min_version` (to refuse a list that goes back).
* New: `index.new_revoked(entries, version=, now=, days=30)` writes a list in the new format. Sign it with `signing.sign_file` as before. It also writes `signed` (the signing time) and refuses `days` above 90. `days=None` leaves out `expires`, for a list that goes into the signed update list.
* New: a hard cap of 90 days. A list with an `expires` more than 90 days after its signing time (the `signed` field, or the time of the check when there is none) is refused with `RevokedTooLong`. The default stays 30 days.
* New: `tufkeys.fetch_revoked(mirrors, root, cache)` reads the official revocation list as the TUF target `ext/revoked.yaml` of the `extensions-verified` role, with `tuf.ngclient` from the shipped root. It never raises for a network, TUF or file fault. It returns a `RevokedStatus` (`fresh`, `entries`, `confirmed_at`, `version`, `reason`, `known`, `notice()`). A frozen or replayed list, an expired timestamp or snapshot, or a list that went back in `version` gives a stale status with the last confirmed list, so installed extensions keep running and only new installs and updates wait ("Could not confirm the latest list for N days."). On this path the list's own `expires` is optional, because the TUF timestamp and snapshot supply the freshness (it is still obeyed and capped when present). On the plain index path (`parse_revoked`, `index-check`) `expires` stays required.
* New: `texzel_ext.revokedlist` holds the list rules and the `Revoked*` errors, with no SDK imports, so a release tool can load `tufkeys` alone. `index` re-exports the names (`RevokedError`, `RevokedExpired`, `RevokedOldFormat`, and the new `RevokedTooLong`).
* New: `texzel ext index-check` reports `revoked_expired` and `revoked_format`. `check_index` takes `now`.
* New: `texzel_ext.tufkeys`. The Texzel extension key is a delegated role (`extensions-verified`) of the signed update list, so it can be rotated by a new `targets.json` or through root without a server release. `keys_from_targets` reads the keys of a checked `targets.json`, and `fetch_keys` checks the list with `tuf.ngclient` and returns them. Each key carries a `minisign_id` field.
* `signing.verify_file`, `index.parse_revoked`, `index.verify_artifact` and `indexci.check_index` take a list of keys as well as one key (two are trusted while a key is rotated). `texzel ext index-check --texzel-key` can be given twice.
* New dependency: `tuf>=7.0.1`.
* New: `ctx.api` waits out a 429 from Texzel (the server limit is 10 calls a second, bursts of 20) and tries again up to 3 times, following `Retry-After` up to 5 seconds.

## 0.2.1

Same code as 0.2.0. Needs the same Texzel server release.

* `vendor/texzel-proto/VENDOR.toml` now names the public texzel-proto repository on GitHub (tag v1.0.1, commit 6c25204802969a9e440c6e59c7d6ccb2f62d184b). The vendored files are byte for byte the same as in 0.2.0.
* The README installs texzel-ext at v0.2.1.

## 0.2.0

Needs the Texzel server release that vendors texzel-ext 0.2.0 and texzel-proto 1.0.1.

* New dependency: `texzel-proto>=1.0.1,<2`. The device cluster table (`devicecaps`) now lives there. `texzel_ext.devicecaps` is one line that points at `texzel_proto.devicecaps`, so `from texzel_ext import devicecaps` and every name in it (private ones too) work as before.
* While texzel-proto is private, this repository carries a copy of the tag in `vendor/texzel-proto` (with `VENDOR.toml`), and `[tool.uv.sources]` points at it, so `uv lock`, `uv run` and `uv build` work offline. Delete both when texzel-proto is on PyPI.
* No schema changed. `manifest`, `events` and `index` schemas and the event fixtures are byte for byte the same as in 0.1.1.
* The clean install test and `tools/ci.sh` build the wheel of every vendored copy and install it next to the SDK wheel, because texzel-proto is not on PyPI yet.
* `tools/scrub_check.sh` does not scan `vendor/`. A vendored copy is scanned by its own repository.

## 0.1.1

* `texzel ext new --connector calendar` now writes a calendar source. It reads events with `list_events` from a made up host in `permissions.network`, asks for `calendar:read` only, and has tests that use the SDK harness. Before, it wrote the same project as no connector.
* `texzel ext new --kind remote` and `--kind no-code` now write a `tests/` folder, so `texzel ext test` and `texzel ext package` pass on a new project of every kind. Before, both failed with "no tests ran".
* The test suite generates every kind and connector (plain code, tasks, calendar, remote, no-code) and runs `validate`, `test` and `package` on each.
* `texzel ext new` refuses `--connector` with `--kind remote` or `no-code` (exit code 2). Before, it ignored the option.
* `texzel ext validate` says the fix for an undeclared host once, not twice in the same line.

## 0.1.0

First release as its own repository. The code and the tests come from the `sdk/` folder of the Texzel server repository, with these changes:

* The SDK has its own `NOTICE`, `CREDITS.md`, CLA, contributing guide and trademark policy.
* The tests that read the server's `docs/extensions` folder stayed with the server. Here, the sample events are checked against the `events.schema.json` that ships in the package, and the index example is written into the test.
* New: a test that builds the wheel, installs it in a clean venv with no Texzel server, and runs `texzel ext new`, `test` and `package`. It also checks that a server command and `workflow validate` fail with a plain message.
* The comment in `routes.py` no longer names `tools/ext_routes.py`. That tool never existed. The route table is a copy kept by hand, and a test in the server repository checks it.
