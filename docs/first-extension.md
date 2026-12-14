# Your first extension

## What `new` makes

The project holds your code (`src/demo/__init__.py`), `tests/test_demo.py`, `texzel-extension.yaml`, a licence, and release workflows for GitHub and Gitea. It also holds `AGENTS.md`, the rule sheet for a coding assistant. It gives the build loop (validate, test, fix) and rules such as naming every host in `permissions.network`, never keeping a secret in code, and making a repeated event give the same result.

The options of `new` are:

* `--connector tasks` writes a task connector, which keeps Texzel tasks and the items of a to-do service in step, in both directions. The generated code talks to a made up service at `api.example.com` with an API key. You replace the address and the calls with those of your service.
* `--connector calendar` writes a calendar source, which gives Texzel your calendar events so it can use them for titles, speaker names and memos. It reads events through `list_events` from a made up service at `api.example.com` with an API key, and marks an event `private` when the service says so, because Texzel does not keep a private event. It asks for `calendar:read` only, so its risk level is `safe`. It does not write entries. To let Texzel write entries, add `create_event` and `delete_event` and add `calendar:write` to `permissions.data` (that scope is `moderate`). `validate` reports `scope_missing` if you add the calls and forget the scope (all codes are listed under [Bad input](limits.md#bad-input)).
* No `--connector` gives a plain event handler. It logs each `recording.processed` event.
* `--kind remote` makes an extension that runs on your own server and receives signed events over HTTP. Its `tests/` folder checks the manifest (kind, `https` address, known event types) and shows how to build a signed request and check the signature rule, so you can post the same request to your server.
* `--kind no-code` makes one with a manifest and templates only. Its `tests/` folder checks that the manifest is valid and that each template is in the project and starts with front matter.
* `--events` is a comma separated list of event types to handle, such as `--events recording.processed,task.confirmed`. The valid types are the ones `texzel ext events` prints. The generated code handles only `recording.processed`, so add an `@ext.on("<type>")` handler for each other type (`ext` is the `Extension` object in your code, see [Python API](python-api.md)), or `validate` reports `handler_missing`. `--connector tasks` and `--connector calendar` ignore `--events`.
* `--connector` works only with `--kind code`. With `remote` or `no-code`, `new` stops with exit code 2.
* `--dir` sets the folder (default: the name). `--id` sets the extension id (default: `io.github.<your git user name>.<name>`).

## The first test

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

`h.http.post(url).respond(...)` mocks one request. You can mock only a host that the manifest lists under `permissions.network` (here `api.example.com`, see [A manifest](manifest.md#a-manifest)). On a real server, the egress proxy (the gate that every outgoing call of an extension passes through) adds the sign in header to each call. The harness does the same, so the recorded call already holds `Bearer test-key`.

## Trying an extension with dev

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
