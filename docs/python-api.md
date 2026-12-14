# Python API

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

## The harness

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

## What you can use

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
