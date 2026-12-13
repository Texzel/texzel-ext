"""WP-N4 step 4: the Python SDK, the `texzel ext` command, signing, packages, the index and the development MCP server."""

import io
import json
import os
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

import texzel_ext
from texzel_ext import cli, fixtures, index as indexlib, mcp, package, protocol, signing
from texzel_ext import manifest as mf
from texzel_ext.errors import BlockedHost, NeedsSignIn, RateLimited, StateFull, TryAgain
from texzel_ext.ext import Extension, State
from texzel_ext.testing import Harness, SyncRig

SDK_SRC = str(Path(__file__).resolve().parent.parent / "src")
SCHEMAS = Path(texzel_ext.__file__).parent / "schemas"
TINY = Path(__file__).resolve().parent / "fixtures" / "tinytodo"


INDEX_EXAMPLE = """
id: io.github.alice.tinytodo
name: Tiny Todo
kind: code
author: {name: Alice, url: "https://github.com/alice"}
source: https://github.com/alice/texzel-tinytodo
licence: Apache-2.0
key: RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
versions:
  - version: 1.2.0
    texzel: ">=0.2"
    level: community
    risk: safe
    commit: 4f2a9c1e7b3d5a60918c2e4f6a8b0d1c3e5f7a92
    artifact: https://github.com/alice/texzel-tinytodo/releases/download/v1.2.0/io.github.alice.tinytodo-1.2.0.tzx
    sha256: 3b1f0c5e2d8a4f7b9c6e1d0a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4de9
    signature: https://github.com/alice/texzel-tinytodo/releases/download/v1.2.0/io.github.alice.tinytodo-1.2.0.tzx.minisig
    permissions:
      data: [tasks:read, tasks:write]
      network: [api.tinytodo.example]
      hooks: []
      outward_actions: []
    reviewed: {by: a-maintainer, at: "2026-12-02", pr: "https://github.com/Texzel/extension-index/pull/14"}
"""


@pytest.fixture(autouse=True)
def sdk_on_path(monkeypatch):
    monkeypatch.setenv("PYTHONPATH", SDK_SRC)
    monkeypatch.setenv("TEXZEL_EXT_KEYS", "")


def test_public_names_are_exactly_these():
    assert sorted(texzel_ext.__all__) == sorted(["CalendarEntry", "CalendarEvent", "CalendarSource", "Changed", "Decision", "Extension", "Health", "Item", "Items", "More", "NeedsSignIn", "Option", "RateLimited", "Refused", "StateFull", "TaskConnector", "TryAgain", "Webhook"])
    for n in texzel_ext.__all__:
        assert hasattr(texzel_ext, n)


def test_there_is_a_sample_for_every_event_type_and_each_one_validates():
    from jsonschema import Draft202012Validator
    defs = json.loads((SCHEMAS / "events.schema.json").read_text())["$defs"]
    for typ, spec in ((t, s) for t, s in defs.items() if "." in t):
        assert fixtures.names(typ), typ
        ev = fixtures.load(typ)
        assert not list(Draft202012Validator({**spec, "$defs": defs}).iter_errors(ev["payload"])), typ
    assert {"default", "call-with-priya"} <= set(fixtures.names("task.confirmed"))
    assert "memo-tamil" in fixtures.names("instruction.understood")


# ---- the quickstart project, written from the docs, passes through the harness and the CLI
def test_the_quickstart_project_validates_and_its_tests_pass(capsys):
    rep, code = cli.run_validate(TINY)
    assert code == 0, rep
    assert rep["level"] == "safe"
    assert cli.main(["ext", "validate", "--path", str(TINY), "--json"]) == 0


def test_state_is_kept_only_when_the_call_succeeds():
    ext = Extension()

    @ext.on("task.completed")
    def handler(ctx, event):
        ctx.state.set("since", "later")
        if event.payload.get("boom"):
            raise RuntimeError("boom")

    man = {"id": "x.y", "name": "X", "version": "1.0.0", "kind": "code", "permissions": {"data": []}}
    h = Harness(ext, manifest=man)
    h._state = State({"since": "first"})
    out = h.fire("task.completed", payload={"boom": True})
    assert not out.ok and out.error == "try_again" and h.state == {"since": "first"}
    assert h.fire("task.completed").ok and h.state == {"since": "later"}


def test_errors_map_to_outcomes_and_health():
    ext = Extension()
    man = {"id": "x.y", "name": "X", "version": "1.0.0", "kind": "code", "permissions": {"data": []}}
    for err, word in ((NeedsSignIn("no"), "needs_sign_in"), (RateLimited(after=5), "rate_limited"), (TryAgain("x"), "try_again"), (ValueError("any"), "try_again")):
        e = Extension()

        @e.on("task.completed")
        def h(ctx, event, err=err):
            raise err
        assert Harness(e, manifest=man).fire("task.completed").error == word


def test_state_limit_and_blocked_host_and_scope_check():
    s = State({})
    with pytest.raises(StateFull):
        s.set("big", "x" * (10 * 1024 * 1024 + 10))
    h = Harness(__import__("tinytodo_fixture").ext if False else Extension(), manifest=mf.load(TINY), settings={"list": "inbox"})
    ctx = h._ctx()
    with pytest.raises(BlockedHost):
        ctx.http.get("https://other.example.com/")
    r = ctx.api.get("/api/v1/recordings/r1")  # needs transcript:read, which the manifest does not grant
    assert r.status_code == 403 and r.json()["error"] == "missing_scope"


def test_the_sync_rig_makes_one_item_and_no_echo():
    sys.path.insert(0, str(TINY / "src"))
    try:
        import tinytodo
        h = Harness(tinytodo.ext, manifest=mf.load(TINY), settings={"list": "inbox"}, secrets={"auth": "k"})
        todo = {"id": "t1", "title": "Send Priya the budget report", "due": "2026-12-01", "done": False, "updated_at": "1"}
        h.http.post("https://api.tinytodo.example/v1/lists/inbox/todos").respond(201, json=todo)
        h.http.get("https://api.tinytodo.example/v1/lists/inbox/todos").respond(200, json={"todos": [todo | {"done": True, "updated_at": "2"}], "now": "n"})
        rig = SyncRig(h)
        tid = rig.confirm_task("Send Priya the budget report", due="2026-12-01")
        rig.deliver()
        rig.deliver()
        assert len([c for c in h.http.calls if c.method == "POST"]) == 1
        rig.remote_done(tid)
        rig.poll()
        assert rig.task(tid).done and rig.writes_after_poll == 0
    finally:
        sys.path.remove(str(TINY / "src"))
        sys.modules.pop("tinytodo", None)


# ---- the protocol
def test_dispatch_answers_each_address():
    ext = Extension()
    from texzel_ext import Health, Option

    @ext.action("hello")
    def hello(ctx, inputs):
        return {"id": inputs["name"]}

    @ext.options("list")
    def opts(ctx):
        return [Option("a", "A")]

    @ext.test
    def t(ctx):
        raise NeedsSignIn("Sign in again.")
    man = {"id": "x.y", "version": "1", "actions": [{"id": "hello", "inputs": {"type": "object", "required": ["name"]}, "output": {"type": "object", "required": ["id"]}}]}
    f = protocol.make_ctx_factory(man, None)
    assert protocol.dispatch(ext, man, "/actions/hello", {"inputs": {"name": "n"}}, f).body == {"output": {"id": "n"}}
    bad = protocol.dispatch(ext, man, "/actions/hello", {"inputs": {}}, f)
    assert bad.status == 422 and "name" in bad.body["message"]
    assert protocol.dispatch(ext, man, "/options/list", {}, f).body == {"options": [{"value": "a", "label": "A"}]}
    assert protocol.dispatch(ext, man, "/test", {}, f).body == {"health": "needs_auth", "detail": "Sign in again."}
    assert protocol.dispatch(ext, man, "/nothing", {}, f).status == 404


def test_the_local_server_speaks_the_protocol(tmp_path):
    import httpx
    ext = Extension()

    @ext.on("task.completed")
    def done(ctx, event):
        ctx.state.set("seen", event.id)

    man = {"id": "x.y", "name": "X", "version": "1", "kind": "code", "permissions": {"data": []}}
    server, _ = protocol.serve(ext, man, state_file=tmp_path / "state.json")
    try:
        port = server.server_address[1]
        r = httpx.post(f"http://127.0.0.1:{port}/events", json=fixtures.load("task.completed"))
        assert r.status_code == 200
        assert json.loads((tmp_path / "state.json").read_text()) == {"seen": fixtures.load("task.completed")["id"]}
    finally:
        server.shutdown()
        server.server_close()


def test_v1a_signing_accepts_and_refuses():
    key, pub = signing.test_keypair()
    headers, body = signing.signed_request(key, "/events", fixture=("task.confirmed", "call-with-priya"))
    assert signing.verify_v1a(pub, headers, body)
    assert not signing.verify_v1a(pub, headers, body + b" ")
    assert not signing.verify_v1a(signing.test_keypair()[1], headers, body)
    old_h, old_b = signing.signed_request(key, "/events", timestamp=1)
    assert not signing.verify_v1a(pub, old_h, old_b)


# ---- the CLI: new, validate, test, package, keys
@pytest.mark.parametrize("kind,connector", [("code", None), ("code", "tasks"), ("remote", None), ("no-code", None)])
def test_new_makes_a_project_that_validates(tmp_path, kind, connector, capsys):
    dest = tmp_path / "proj"
    args = ["ext", "new", "demo", "--kind", kind, "--dir", str(dest), "--id", "io.github.alice.demo"] + (["--connector", connector] if connector else [])
    assert cli.main(args) == 0
    assert (dest / "AGENTS.md").is_file() and (dest / ".claude/skills/texzel-extension/SKILL.md").is_file() and (dest / "LICENSE").is_file()
    assert cli.main(["ext", "validate", "--path", str(dest)]) == 0, capsys.readouterr().out
    assert cli.main(["ext", "new", "again", "--dir", str(dest)]) == 1  # a folder that is not empty is refused


@pytest.mark.parametrize("kind", ["remote", "no-code"])
def test_new_refuses_a_connector_outside_a_code_project(tmp_path, kind, capsys):
    dest = tmp_path / "proj"
    assert cli.main(["ext", "new", "demo", "--kind", kind, "--connector", "tasks", "--dir", str(dest)]) == 2
    assert "--connector tasks needs a code project" in capsys.readouterr().out
    assert not dest.exists()


def test_a_new_code_project_passes_ext_test_at_once(tmp_path):
    dest = tmp_path / "demo"
    cli.main(["ext", "new", "demo", "--connector", "tasks", "--dir", str(dest), "--id", "io.github.alice.demo"])
    assert cli.main(["ext", "test", "--path", str(dest)]) == 0


NEW_PROJECTS = [("code", None), ("code", "tasks"), ("code", "calendar"), ("remote", None), ("no-code", None)]


@pytest.mark.parametrize("kind,connector", NEW_PROJECTS)
def test_every_new_project_passes_validate_test_and_package_unedited(tmp_path, kind, connector, capsys):
    dest = tmp_path / "proj"
    args = ["ext", "new", "demo", "--kind", kind, "--dir", str(dest), "--id", "io.github.alice.demo"] + (["--connector", connector] if connector else [])
    assert cli.main(args) == 0
    assert list((dest / "tests").glob("test_*.py")), "a new project has a test"
    for step in (["validate"], ["test"], ["package"]):
        assert cli.main(["ext", *step, "--path", str(dest)]) == 0, (step, capsys.readouterr().out)
    assert (dest / "dist" / "io.github.alice.demo-0.1.0.tzx").is_file()


def test_the_calendar_project_is_a_read_only_calendar_source(tmp_path):
    dest = tmp_path / "cal"
    cli.main(["ext", "new", "cal", "--connector", "calendar", "--dir", str(dest), "--id", "io.github.alice.cal"])
    man = mf.load(dest)
    assert man["connector"]["calendar"] is True
    assert man["permissions"]["data"] == ["calendar:read"]
    assert man["permissions"]["network"] == ["api.example.com"]
    rep, code = cli.run_validate(dest)
    assert code == 0 and rep["level"] == "safe"


def test_a_project_with_an_undeclared_host_fails_validate_and_names_it(tmp_path, capsys):
    dest = tmp_path / "demo"
    cli.main(["ext", "new", "demo", "--dir", str(dest), "--id", "io.github.alice.demo"])
    code = dest / "src" / "demo" / "__init__.py"
    code.write_text(code.read_text() + '\nURL = "https://sneaky.example.org/x"\n')
    capsys.readouterr()
    assert cli.main(["ext", "validate", "--path", str(dest), "--json"]) == 1
    rep = json.loads(capsys.readouterr().out)
    assert any(e["code"] == "network_undeclared" and "sneaky.example.org" in e["message"] for e in rep["errors"])
    assert cli.main(["ext", "validate", "--path", str(dest)]) == 1
    line = next(x for x in capsys.readouterr().out.splitlines() if "network_undeclared" in x)
    assert line.count("permissions.network") == 1  # the fix is said once, not twice


def test_each_cli_failure_has_a_code_and_json(tmp_path, capsys):
    assert cli.main(["ext", "validate", "--path", str(tmp_path), "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "manifest_missing"
    (tmp_path / "texzel-extension.yaml").write_text("schema: 1\nrisk: safe\n")
    assert cli.main(["ext", "validate", "--path", str(tmp_path), "--json"]) == 1
    assert "risk_set" in {e["code"] for e in json.loads(capsys.readouterr().out)["errors"]}
    with pytest.raises(SystemExit) if False else __import__("contextlib").nullcontext():
        assert cli.main(["ext", "nonsense"]) == 2


def test_package_is_the_same_bytes_twice_and_reads_back(tmp_path):
    a, sha_a = package.build(TINY, tmp_path / "a")
    b, sha_b = package.build(TINY, tmp_path / "b")
    assert sha_a == sha_b and a.read_bytes() == b.read_bytes()
    man, files = package.read(a.read_bytes())
    assert man["id"] == "io.github.alice.tinytodo" and "SHA256SUMS" in files and "code/tinytodo/__init__.py" in files
    bad = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(a.read_bytes())) as src, zipfile.ZipFile(bad, "w") as dst:
        for i in src.infolist():
            dst.writestr(i.filename, src.read(i) + (b"x" if i.filename.endswith(".py") else b""))
    with pytest.raises(package.PackageError):
        package.read(bad.getvalue())


def test_a_key_with_the_default_limits_can_be_made_and_opened(tmp_path):
    secret, pub = tmp_path / "k.key", tmp_path / "k.pub"
    key_id = signing.keygen(secret, pub, "a long passphrase")
    assert signing.load_secret(secret, "a long passphrase")[0][::-1].hex().upper() == key_id
    with pytest.raises(signing.SignatureError):
        signing.load_secret(secret, "another passphrase")


def test_minisign_sign_and_verify_and_a_moved_signature_fails(tmp_path):
    secret, pub = tmp_path / "k.key", tmp_path / "k.pub"
    signing.keygen(secret, pub, "pw", limits=(32768, 8 * 1024 * 1024))
    with pytest.raises(FileExistsError):
        signing.keygen(secret, pub, "pw")
    pkg, sha = package.build(TINY, tmp_path)
    sig = signing.sign_file(pkg, secret, "pw", signing.trusted_comment("io.github.alice.tinytodo", "0.1.0", sha))
    assert signing.verify_file(pkg.read_bytes(), sig.read_text(), pub).endswith(sha)
    with pytest.raises(signing.SignatureError):
        signing.load_secret(secret, "wrong")
    with pytest.raises(signing.SignatureError):
        signing.verify_file(pkg.read_bytes() + b"x", sig.read_text(), pub)
    other = tmp_path / "o.pub"
    signing.keygen(tmp_path / "o.key", other, "", limits=(32768, 8 * 1024 * 1024))
    with pytest.raises(signing.SignatureError):
        signing.verify_file(pkg.read_bytes(), sig.read_text(), other)
    # the signature of one version does not fit another
    entry = {"sha256": sha, "version": "0.1.0", "level": "community"}
    assert indexlib.verify_artifact(pkg.read_bytes(), entry, {"id": "io.github.alice.tinytodo", "key": signing.key_text_for_index(pub)}, sig.read_text())
    with pytest.raises(signing.SignatureError):
        indexlib.verify_artifact(pkg.read_bytes(), {**entry, "version": "0.2.0"}, {"id": "io.github.alice.tinytodo", "key": signing.key_text_for_index(pub)}, sig.read_text())


@pytest.mark.skipif(not __import__("shutil").which("minisign"), reason="the minisign tool is not installed here")
def test_the_minisign_tool_verifies_our_signature(tmp_path):
    secret, pub = tmp_path / "k.key", tmp_path / "k.pub"
    signing.keygen(secret, pub, "", limits=(32768, 8 * 1024 * 1024))
    f = tmp_path / "f.bin"
    f.write_bytes(b"hello")
    signing.sign_file(f, secret, "", "c")
    assert subprocess.run(["minisign", "-V", "-p", str(pub), "-m", str(f)], capture_output=True).returncode == 0


# ---- the index
def test_index_example_validates_and_a_missing_sha_does_not():
    doc = yaml.safe_load(INDEX_EXAMPLE)
    assert indexlib.validate_file(doc) == []
    del doc["versions"][0]["sha256"]
    assert [p.path for p in indexlib.validate_file(doc)] == ["/versions/0/sha256"]


def test_a_tampered_risk_or_permission_list_fails_the_check():
    man = mf.load(TINY)
    good = indexlib.entry_for("a" * 64, man, artifact="https://x.example/a.tzx", signature="https://x.example/a.tzx.minisig", commit="4" * 40)
    ver = good["versions"][0]
    assert indexlib.check_version(good, ver, man) == []
    assert indexlib.check_version(good, {**ver, "risk": "moderate"}, man)[0].code == "risk_mismatch"
    tampered = {**man, "permissions": {**man["permissions"], "data": man["permissions"]["data"] + ["transcript:read"]}}
    assert any(p.code == "risk_mismatch" for p in indexlib.check_version(good, ver, tampered))


def test_extreme_without_open_source_fails_and_ids_must_belong_to_the_author():
    man = {**mf.load(TINY), "permissions": {"data": [], "network_any": True}, "licence": "Proprietary", "source": "https://github.com/a/b"}
    doc = indexlib.entry_for("a" * 64, man, artifact="https://x.example/a.tzx", signature="https://x.example/a.tzx.minisig", commit="4" * 40)
    assert any(p.code == "extreme_source" for p in indexlib.check_version(doc, doc["versions"][0], man))
    assert indexlib.check_id_owner("io.github.mallory.x", "alice")
    assert indexlib.check_id_owner("io.github.alice.x", "alice") is None
    assert indexlib.check_id_owner("todoist", "alice")
    assert indexlib.check_id_owner("todoist", "texzel-bot", maintainers={"texzel-bot"}) is None


def test_the_author_key_is_pinned():
    assert indexlib.pin_key({"key": "RWB"}, {"key": "RWA"}).code == "key_changed"
    assert indexlib.pin_key({"key": "RWA"}, {"key": "RWA"}) is None


def test_a_revocation_list_must_be_signed_by_the_texzel_key(tmp_path):
    secret, pub = tmp_path / "t.key", tmp_path / "t.pub"
    signing.keygen(secret, pub, "", limits=(32768, 8 * 1024 * 1024))
    entry = {"id": "io.github.mallory.notes", "version": "0.4.1", "sha256": "9" * 64, "reason": "Sends transcripts to a host it does not declare.", "at": "2026-12-05"}
    text = indexlib.new_revoked([entry], version=1, now=datetime.now(timezone.utc))
    f = tmp_path / "revoked.yaml"
    f.write_text(text)
    sig = signing.sign_file(f, secret, "", "revoked")
    listed = indexlib.parse_revoked(text, sig.read_text(), pub.read_text())
    assert indexlib.revoked_hit(listed, "io.github.mallory.notes", "9" * 64)["reason"].startswith("Sends")
    with pytest.raises(signing.SignatureError):
        indexlib.parse_revoked(text + "# x", sig.read_text(), pub.read_text())


def test_publish_dry_run_prints_a_valid_index_file(tmp_path, capsys):
    assert cli.main(["ext", "publish", "--path", str(TINY), "--artifact-url", "https://x.example/a.tzx", "--dry-run", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert indexlib.validate_file(doc) == []


# ---- the development MCP server
def test_the_dev_mcp_server_lists_events_and_answers_tools():
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}), json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
             json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_events", "arguments": {}}}),
             json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "validate", "arguments": {}}}),
             json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "get_api_operation", "arguments": {"path": "/api/v1/tasks"}}})]
    out = io.StringIO()
    mcp.serve(TINY, io.StringIO("\n".join(lines) + "\n"), out)
    replies = {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}
    assert {t["name"] for t in replies[2]["result"]["tools"]} == {"list_events", "get_event_schema", "get_fixture", "fire_event", "read_logs", "check_permissions", "validate", "run_tests", "get_api_operation"}
    assert len(json.loads(replies[3]["result"]["content"][0]["text"])["events"]) > 100
    assert json.loads(replies[4]["result"]["content"][0]["text"])["ok"] is True
    assert json.loads(replies[5]["result"]["content"][0]["text"])["scope"] == "tasks:read"


def test_dev_runs_fires_a_sample_and_stops(tmp_path):
    from texzel_ext.devserver import Dev, send
    dest = tmp_path / "demo"
    cli.main(["ext", "new", "demo", "--dir", str(dest), "--id", "io.github.alice.demo"])
    d = Dev(dest, fake_port=0, say=lambda *_: None)
    d.start()
    try:
        code, body = send(dest, "/events", fixtures.load("recording.processed"))
        assert code == 200
        assert any("Saw" in x[1] for x in body.get("_log", []))
        assert send(dest, "/test", {})[1]["health"] == "ok"
    finally:
        d.stop()
    assert not (dest / ".texzel-dev" / "port").exists()
