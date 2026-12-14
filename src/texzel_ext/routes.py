"""A copy of the server's route table for the harness's fake API (build contract J6): which scope opens which route.

It is a copy of the Texzel server's `texzel_server.scopes`, kept by hand. A test in the Texzel server repository (tests/test_ext_capabilities.py) checks
that the copy and the server agree for every route in the table. A route that is not here is the owner's alone, so an extension gets 403 on it, as on a real server.
"""

from __future__ import annotations

import re

# (method, path regex, scope). Written from the "What it opens" table of docs/extensions/permissions.md.
ROUTES: list[tuple[str, str, str]] = [
    ("GET", r"/api/v1/recordings", "recordings:read"),
    ("GET", r"/api/v1/home", "recordings:read"),
    ("GET", r"/api/v1/days/[^/]+", "recordings:read"),
    ("GET", r"/api/v1/calendar", "recordings:read"),
    ("GET", r"/api/v1/tags", "recordings:read"),
    ("GET", r"/api/v1/people", "recordings:read"),
    ("GET", r"/api/v1/languages", "recordings:read"),
    ("GET", r"/api/v1/version", "recordings:read"),
    ("GET", r"/api/v1/recordings/[^/]+/(history|versions|timemap)", "recordings:read"),
    ("GET", r"/api/v1/recordings/[^/]+", "transcript:read"),
    ("GET", r"/api/v1/recordings/[^/]+/(translations|suggestions|cuts)", "transcript:read"),
    ("GET", r"/api/v1/search(/meaning)?", "transcript:read"),
    ("GET", r"/api/v1/recordings/[^/]+/audio", "audio:read"),
    ("PATCH", r"/api/v1/recordings/[^/]+", "recordings:write"),
    ("POST", r"/api/v1/recordings/[^/]+/(ops|undo|redo|markers)", "recordings:write"),
    ("GET", r"/api/v1/tasks", "tasks:read"),
    ("GET", r"/api/v1/task-connections", "tasks:read"),
    ("POST", r"/api/v1/recordings/[^/]+/tasks", "tasks:write"),
    ("PATCH", r"/api/v1/tasks/[^/]+", "tasks:write"),
    ("DELETE", r"/api/v1/tasks/[^/]+", "tasks:write"),
    ("GET", r"/api/v1/events(/stream)?", "events:read"),
    ("GET", r"/api/v1/instructions/[^/]+", "instruction:read"),
    ("GET", r"/api/v1/calendar/events", "calendar:read"),
    ("POST", r"/api/v1/calendar/events", "calendar:write"),
    ("DELETE", r"/api/v1/calendar/events/[^/]+", "calendar:write"),
    ("GET", r"/api/v1/vault/notes/.+", "vault:write"),
    ("PUT", r"/api/v1/vault/notes/.+", "vault:write"),
    ("DELETE", r"/api/v1/vault/notes/.+", "vault:write"),
    ("POST", r"/api/v1/ext-ai/ask", "ai:ask"),  # opened by `permissions.ai`, not by a data scope. Use ctx.ai.ask.
    ("POST", r"/api/v1/ext-files/(offer|render)", "files:offer"),  # a file for the owner to download. Use ctx.files.offer and ctx.files.offer_pdf.
    ("POST", r"/api/v1/ext-mail/send", "mail:send"),  # an email to the owner. Use ctx.mail.send.
    ("GET", r"/api/v1/ext-transfer/.+", "audio:read"),  # the audio of a recording, streamed by the server to a host that the owner approved. Use ctx.transfer.
    ("POST", r"/api/v1/ext-transfer/.+", "audio:read"),
    ("GET", r"/api/v1/workflows(/.*)?", "workflows:read"),
    ("GET", r"/api/v1/runs(/.*)?", "workflows:read"),
    ("POST", r"/api/v1/uploads(/.*)?", "uploads:write"),
    ("POST", r"/api/v1/imports/.*", "uploads:write"),
    ("GET", r"/api/v1/device-profiles(/.*)?", "devices:read"),
    ("GET", r"/api/v1/devices/[^/]+/capabilities", "devices:read"),
]
PUBLIC = [r"/api/v1/openapi\.json", r"/api/v1/scopes", r"/api/v1/schema/.*"]


def scope_for(method: str, path: str) -> str | None:
    """The scope that opens the route, "" for a public route, None for a route that is the owner's alone."""
    path = path.split("?")[0].rstrip("/") or "/"
    for pat in PUBLIC:
        if re.fullmatch(pat, path):
            return ""
    # `/calendar/events` is a longer path than `/calendar`: the exact table order puts the more specific rule first
    best = None
    for m, pat, scope in sorted(ROUTES, key=lambda r: -len(r[1])):
        if m == method.upper() and re.fullmatch(pat, path):
            best = scope
            break
    return best
