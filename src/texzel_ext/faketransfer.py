"""A fake of the transfer routes of a Texzel server, for the test harness: `h.transfer`.

```python
h = Harness(ext)
h.transfer.audio["r1"] = 5_000_000               # the size of the audio of a recording (1,000,000 bytes when it is not set)
h.transfer.answer = (201, "created", {"etag": '"abc"'})   # what the service answers to the next transfers (200 and an empty body when it is not set)
h.fire("recording.processed", recording_id="r1")
h.transfer.sent                                    # every request that the extension made: recording_id, method, host, path, headers, body, range, bytes
h.transfer.last.bytes                              # the bytes that the server would have sent (the whole audio, or the range)
h.transfer.hold = True                             # a transfer stays `running` until you call h.transfer.finish(id, 200) or h.transfer.fail_running(id, "...")
h.transfer.fail("busy")                            # the next call fails: not_allowed, busy, limit_bytes
h.transfer.recordings = {"r1"}                     # the recordings that the extension may read (any recording, when this is None)
h.transfer.paused = True                           # the owner paused the extension
h.transfer.next_day()                              # the day changes, and the count starts again
```

No byte is sent and no address is opened. The fake keeps the rules that do not depend on the owner's machine: the request is checked by the same code as the server
(`texzel_ext.transfer.check_request`), the host must be one that `permissions.network` names for `audio:read` (or a host that a setting holds), the address must be https (or plain
http to an address on a home network), the recording must be one that the extension may read, and a range, the daily total and the number of transfers at once are limited.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import uuid
from urllib.parse import urlsplit
from dataclasses import dataclass

import httpx

from . import risk, transfer as lib
from .errors import TransferBadRequest

__all__ = ["FakeSent", "FakeTransfer"]
__test__ = False

_FAILS = {
    "not_allowed": (403, {"error": "not_allowed", "message": "This extension may not transfer audio."}),
    "busy": (503, {"error": "busy", "message": "Too many transfers run now. Try again in a little while."}),
    "limit_bytes": (429, {"error": "limit_bytes", "message": "This extension sent its daily total of audio.", "after": 3600, "resets_at": "2026-11-28T00:00:00+00:00"}),
}


@dataclass(frozen=True)
class FakeSent:
    transfer_id: str
    recording_id: str
    method: str
    scheme: str
    host: str
    path: str
    headers: dict
    body: dict
    range: dict | None
    bytes: int


class FakeTransfer:
    def __init__(self, harness):
        self._h = harness
        self.audio: dict[str, int] = {}
        self.default_size = 1_000_000
        self.answer: tuple[int, str, dict] = (200, "", {})
        self.hold = False
        self.recordings: set[str] | None = None  # None: any recording that `audio:read` opens
        self.paused = False
        self.bytes_per_day = lib.DEFAULT_BYTES_PER_DAY  # 0 means no limit, as on a server (only the owner sets it)
        self.preparing = False  # a transfer shows the phase `preparing` (the server makes the file of a long recording) until you call finish()
        self.info_busy = 0  # the next calls of info() answer TransferBusy this many times, as a server does while it makes the file
        self.sent: list[FakeSent] = []
        self._keys: dict[str, str] = {}
        self._rows: dict[str, dict] = {}
        self._today = 0
        self._fail: list[str] = []

    @property
    def last(self) -> FakeSent:
        return self.sent[-1]

    def fail(self, what: str) -> "FakeTransfer":
        if what not in _FAILS:
            raise ValueError(f"fail() takes one of {', '.join(_FAILS)}.")
        self._fail.append(what)
        return self

    def next_day(self) -> None:
        self._today = 0

    def finish(self, transfer_id: str, status: int = 200, answer: str = "", headers: dict | None = None) -> None:
        r = self._rows[transfer_id]
        r.update(phase="sending", state="done", status=status, answer=answer[: lib.ANSWER_CHARS], headers=dict(headers or {}), bytes_sent=r["bytes_total"], ended_at=_now())

    def fail_running(self, transfer_id: str, reason: str = "The transfer stopped.") -> None:
        self._rows[transfer_id].update(state="failed", reason=reason, ended_at=_now())

    # ----- the routes -----
    def _may_read(self, recording_id: str) -> bool:
        return "audio:read" in set((self._h.manifest.get("permissions") or {}).get("data") or []) and (self.recordings is None or recording_id in self.recordings)

    def _size(self, recording_id: str) -> int:
        return self.audio.get(recording_id, self.default_size)

    def respond(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path[len(lib.ROUTE):].strip("/")
        if self._fail and path == "start":
            status, payload = _FAILS[self._fail.pop(0)]
            return httpx.Response(status, json=payload)
        if request.method == "GET" and path.startswith("audio/"):
            rid = path[len("audio/"):]
            if not self._may_read(rid):
                return _no("recording_not_allowed", "This extension may not read that recording.")
            if self.info_busy > 0:
                self.info_busy -= 1
                return httpx.Response(503, json={"error": "preparing", "message": "The audio is being prepared. Try again in 5 seconds.", "after": 5})
            return httpx.Response(200, json={"recording_id": rid, "size": self._size(rid), "content_type": "audio/ogg", "duration_ms": 0})
        if request.method == "POST" and path == "start":
            return self._start(request)
        if request.method == "GET" and path in self._rows:
            return httpx.Response(200, json=self._rows[path])
        if request.method == "POST" and path.endswith("/cancel") and path[:-len("/cancel")] in self._rows:
            r = self._rows[path[:-len("/cancel")]]
            if r["state"] == "running":
                r.update(state="cancelled", reason="The extension cancelled the transfer.", ended_at=_now())
            return httpx.Response(200, json=r)
        return httpx.Response(404, json={"error": "not_found", "message": "There is no such transfer."})

    def _start(self, request: httpx.Request) -> httpx.Response:
        import json
        try:
            body = json.loads(request.content or b"{}")
            rid = body["recording_id"]
            req = lib.check_request(body["request"])
            key = lib.check_key(body.get("key"))
        except TransferBadRequest as e:
            return _no("bad_request", e.message, 422)
        except (ValueError, KeyError, TypeError):
            return _no("bad_request", "Send recording_id and request.", 422)
        if key and key in self._keys:  # a start that is sent again gives back the first transfer: nothing is sent twice
            return httpx.Response(202, json=self._rows[self._keys[key]])
        if self.paused:
            return _no("paused", "The owner paused transfers for this extension.")
        if not isinstance(rid, str) or not self._may_read(rid):
            return _no("recording_not_allowed", "This extension may not read that recording.")
        host, scheme = req["host"], req["scheme"]
        have = self._h._hosts()
        if not (host in have or (self._h.manifest.get("permissions") or {}).get("network_any")) or not risk.may_send(self._h.manifest, host, "audio:read", have):
            return _no("host_not_allowed", f"{host} is not a host that this extension may send audio to. The manifest must list it in permissions.network, and the owner must approve it.")
        if scheme == "http" and not _home(host):
            return _no("host_not_allowed", "Texzel sends data from extensions only over https. Plain http works only for a server on your own network that you approved.")
        total = self._size(rid)
        rng = req["range"]
        start = rng["start"] if rng else 0
        end = min(rng["end"], total) if rng and rng["end"] is not None else total
        if start >= total or (rng and rng["end"] is not None and rng["end"] > total):
            return _no("bad_request", "The range is outside the audio.", 422)
        n = end - start
        if sum(1 for r in self._rows.values() if r["state"] == "running") >= lib.PER_EXTENSION:
            return _no("busy", "This extension already has the most transfers that run at once.", 503)
        if self.bytes_per_day and self._today + n > self.bytes_per_day:  # 0 means no limit: the bytes are still counted
            status, payload = _FAILS["limit_bytes"]
            return httpx.Response(status, json=payload)
        tid = uuid.uuid4().hex
        status, text, headers = self.answer
        row = {"id": tid, "state": "running", "recording_id": rid, "host": host, "method": req["method"], "status": None, "answer": "", "headers": {}, "bytes_sent": 0, "bytes_total": n,
               "reason": "", "started_at": _now(), "ended_at": None, "phase": "preparing" if self.preparing else "sending"}
        self._rows[tid] = row
        if key:
            self._keys[key] = tid
        self._today += n
        parts = urlsplit(req["url"])
        self.sent.append(FakeSent(tid, rid, req["method"], scheme, host, parts.path + (f"?{parts.query}" if parts.query else ""), dict(req["headers"]), req["body"], rng, n))
        if not self.hold:
            self.finish(tid, status, text, {k: v for k, v in headers.items() if k.lower() in lib.ANSWER_HEADERS})
        return httpx.Response(202, json=row)


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _no(code: str, message: str, status: int = 403) -> httpx.Response:
    return httpx.Response(status, json={"error": code, "message": message})


def _home(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
