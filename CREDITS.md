# Credits

## Code

texzel-ext is original work of this project. It uses these packages at run time:

| Package | Licence | Used for |
|---|---|---|
| httpx | BSD-3-Clause | The test harness fake network and the `texzel ext` commands that call a server. |
| PyYAML | MIT | Reading `texzel-extension.yaml`. |
| jsonschema | MIT | Checking manifests, events and index files against their schemas. |
| cryptography | Apache-2.0 or BSD-3-Clause | Signing and checking requests and packages. |
| packaging | Apache-2.0 or BSD-2-Clause | Reading version ranges. |
| pytest | MIT | Running your extension's tests with `texzel ext test`. |

## Tools it can call

`texzel ext keygen`, `sign` and `verify` write and read minisign compatible files. The tests compare them with the `minisign` program (ISC licence) when it is installed. The program is not a dependency.

## Test data

The sample events in `src/texzel_ext/fixtures_events/` and the project in `tests/fixtures/tinytodo/` are made up. No real person, address or recording is in them.
