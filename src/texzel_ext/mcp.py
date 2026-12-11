"""The development MCP server (`texzel ext mcp`, build contract L1): the tools of cli.md, over JSON-RPC lines on standard input and output.

It speaks the MCP stdio transport directly (initialize, tools/list, tools/call), so the SDK needs no MCP library.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from . import __version__, codecheck, fixtures, manifest as mf, routes

PROTOCOL = "2025-03-26"


def _schema(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or []}


TOOLS = {
    "list_events": ("Every event type and version.", _schema({})),
    "get_event_schema": ("The payload schema of one event type and version.", _schema({"type": {"type": "string"}, "v": {"type": "integer"}}, ["type"])),
    "get_fixture": ("One sample event.", _schema({"type": {"type": "string"}, "name": {"type": "string"}}, ["type"])),
    "fire_event": ("Send a sample event to the extension that texzel ext dev runs, and give the result.", _schema({"type": {"type": "string"}, "fixture": {"type": "string"}}, ["type"])),
    "read_logs": ("The latest lines of ctx.log from texzel ext dev.", _schema({"limit": {"type": "integer"}})),
    "check_permissions": ("The hosts and API routes the code needs, compared with the manifest.", _schema({})),
    "validate": ("The same as texzel ext validate --json.", _schema({})),
    "run_tests": ("The same as texzel ext test --json.", _schema({})),
    "get_api_operation": ("One route of the Texzel REST API: its method, path and the scope that opens it.", _schema({"method": {"type": "string"}, "path": {"type": "string"}}, ["path"])),
}


def call(root: Path, name: str, a: dict) -> dict:
    from .cli import run_validate
    if name == "list_events":
        return {"events": [{"type": t, "v": 1, "samples": fixtures.names(t)} for t in fixtures.types()]}
    if name == "get_event_schema":
        defs = json.loads((Path(__file__).parent / "schemas" / "events.schema.json").read_text())["$defs"]
        return defs.get(a["type"]) or {"error": f"No event type {a['type']}."}
    if name == "get_fixture":
        return fixtures.load(a["type"], a.get("name", "default"))
    if name == "fire_event":
        from .devserver import send
        code, body = send(root, "/events", fixtures.load(a["type"], a.get("fixture") or "default"))
        return {"status": code, "body": body}
    if name == "read_logs":
        f = root / ".texzel-dev" / "logs.jsonl"
        lines = [json.loads(x) for x in f.read_text().splitlines()] if f.is_file() else []
        return {"lines": lines[-int(a.get("limit", 50)):]}
    if name == "check_permissions":
        man = mf.load(root)
        found = [p.to_dict() for p in codecheck.check(root, man) if p.code in ("network_undeclared", "scope_missing")]
        return {"declared": man.get("permissions"), "problems": found}
    if name == "validate":
        return run_validate(root)[0]
    if name == "run_tests":
        r = subprocess.run([sys.executable, "-m", "texzel_ext", "ext", "test", "--json", "--path", str(root)], capture_output=True, text=True)
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "output": (r.stdout + r.stderr)[-3000:]}
    if name == "get_api_operation":
        method = a.get("method", "GET").upper()
        scope = routes.scope_for(method, a["path"])
        return {"method": method, "path": a["path"], "scope": scope if scope is not None else "owner only (no extension token opens it)"}
    return {"error": f"No tool {name}."}


def handle(root: Path, msg: dict) -> dict | None:
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}}, "serverInfo": {"name": "texzel-ext", "version": __version__}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": n, "description": d, "inputSchema": s} for n, (d, s) in TOOLS.items()]}}
    if method == "tools/call":
        p = msg.get("params") or {}
        try:
            data = call(root, p.get("name", ""), p.get("arguments") or {})
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}], "isError": False}}
        except Exception as e:  # noqa: BLE001 - a tool error is an answer, not a crash
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": str(e)}], "isError": True}}
    if mid is None:
        return None  # a notification
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"No method {method}."}}


def serve(root: Path, stdin=None, stdout=None) -> int:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            reply = handle(root, json.loads(line))
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Not JSON."}}
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
