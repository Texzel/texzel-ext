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
| python-dateutil | Apache-2.0 and BSD-3-Clause (both apply, read from the package file) | Dates, time zones and repeat rules. Supplied to extensions, and used by `texzel_ext.dates` and `texzel_ext.ical`. |
| icalendar | BSD-2-Clause | Reading and writing iCal files. Supplied to extensions, and used by `texzel_ext.ical`. |
| markdown-it-py | MIT | Markdown to HTML and to blocks. Supplied to extensions, and used by `texzel_ext.text`. |
| mdurl | MIT | A dependency of markdown-it-py. |
| beautifulsoup4 | MIT | HTML to text. Supplied to extensions, and used by `texzel_ext.text`. |
| soupsieve | MIT | A dependency of beautifulsoup4. |
| tzdata | Apache-2.0 (the time zone data is the public domain data of IANA) | Time zones for `zoneinfo` and `dateutil` on a machine with no system time zone files. |
| typing-extensions | PSF-2.0 | A dependency of icalendar. Own extension code may not import it. |

The licence texts of the new packages are in `NOTICE`. They were copied from the files that each package holds, because the metadata of a package can be wrong or empty (markdown-it-py and mdurl give none, and the metadata of python-dateutil says BSD only while its file says Apache and BSD).

## Tools it can call

`texzel ext keygen`, `sign` and `verify` write and read minisign compatible files. The tests compare them with the `minisign` program (ISC licence) when it is installed. The program is not a dependency.

## Test data

The sample events in `src/texzel_ext/fixtures_events/` and the project in `tests/fixtures/tinytodo/` are made up. No real person, address or recording is in them.
