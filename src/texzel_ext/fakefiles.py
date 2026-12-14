"""A fake of the file route of a Texzel server, for the test harness: `h.files`.

```python
h = Harness(ext)
h.fire("recording.processed", recording_id="r1")
h.files.offered                      # the files the extension gave: name, type, size, recording_id, note, data
h.files.last.name                    # "Standup notes.md"
h.files.fail("full")                 # the next call fails: not_allowed, too_big, type_not_allowed, bad_content, too_many, full
h.files.files_per_day = 3            # the daily limit (20 on a server, until the owner changes it). 0 means no limit
h.files.space_bytes = 1_000          # the space for the extension (200 MB on a server). 0 means no limit
h.files.keep_days = 0                # days to keep a file (30 on a server). 0: the file stays until the owner deletes it, and expires_at is None
h.files.recordings = {"r1"}          # the recordings the extension may read (any recording, when this is None)
h.files.next_day()                   # the day changes, and the count starts again
```

No file is written to a disk. The fake keeps the rules of the server that do not depend on the owner's machine: the name is cleaned, the type comes from the list of endings, the first
bytes and an Office file are checked, and the size, the daily count and the space are limited. It uses the same code as the server (`texzel_ext.files.prepare`).
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass

import httpx

from . import files as lib
from . import limits
from .errors import ExtError, FileBadContent, FileTooBig, FileTypeNotAllowed

__all__ = ["FakeFile", "FakeFiles"]
__test__ = False

_FAILS = {
    "not_allowed": (403, {"error": "not_allowed", "message": "This extension may not offer files."}),
    "too_big": (413, {"error": "too_big", "message": "The file is over 20 MB."}),
    "type_not_allowed": (415, {"error": "type_not_allowed", "message": "This type of file is not allowed."}),
    "bad_content": (422, {"error": "bad_content", "message": "The content of the file does not fit its type."}),
    "too_many": (429, {"error": "too_many", "message": "This extension made too many files today.", "after": 3600, "resets_at": "2026-11-28T00:00:00+00:00"}),
    "full": (507, {"error": "full", "message": "This extension uses all of its space for files."}),
}
_READ_SCOPES = ("recordings:read", "transcript:read", "audio:read")


@dataclass(frozen=True)
class FakeFile:
    id: str
    name: str
    ending: str
    content_type: str
    size: int
    recording_id: str | None
    note: str
    data: bytes


class FakeFiles:
    def __init__(self, manifest: dict):
        self.manifest = manifest
        self.offered: list[FakeFile] = []
        self.files_per_day = lib.DEFAULT_FILES_PER_DAY
        self.space_bytes = lib.DEFAULT_SPACE_BYTES
        self.keep_days = lib.KEEP_DEFAULT_DAYS
        self.recordings: set[str] | None = None  # None: any recording that a read scope of the manifest opens
        self._today = 0
        self._fail: list[str] = []

    @property
    def last(self) -> FakeFile:
        return self.offered[-1]

    def fail(self, what: str) -> "FakeFiles":
        """The next call fails with the answer of the server for `what`: one of not_allowed, too_big, type_not_allowed, bad_content, too_many, full."""
        if what not in _FAILS:
            raise ValueError(f"fail() takes one of {', '.join(_FAILS)}.")
        self._fail.append(what)
        return self

    def next_day(self) -> None:
        self._today = 0

    def _may_read(self, recording_id: str) -> bool:
        have = set((self.manifest.get("permissions") or {}).get("data") or [])
        return bool(have & set(_READ_SCOPES)) and (self.recordings is None or recording_id in self.recordings)

    def respond(self, request: httpx.Request) -> httpx.Response:
        """`POST /api/v1/ext-files/offer`: the bytes are the body, the name, the recording and the note are in the query."""
        if self._fail:
            status, payload = _FAILS[self._fail.pop(0)]
            return httpx.Response(status, json=payload)
        q = request.url.params
        return self._accept(q.get("name"), request.content, q.get("recording_id"), q.get("note", ""))

    def respond_render(self, request: httpx.Request) -> httpx.Response:
        """`POST /api/v1/ext-files/render`: a PDF from Markdown. The fake makes a small PDF that holds the Markdown as text. It is not the layout of a real server, only a file that
        passes the same checks."""
        if self._fail:
            status, payload = _FAILS[self._fail.pop(0)]
            return httpx.Response(status, json=payload)
        try:
            body = json.loads(request.content or b"{}")
        except ValueError:
            return httpx.Response(422, json={"error": "bad_request", "message": "The request must be JSON."})
        if not isinstance(body, dict) or set(body) - {"name", "markdown", "recording_id", "note"} or not isinstance(body.get("markdown"), str):
            return httpx.Response(422, json={"error": "bad_request", "message": "Send name and markdown, and only recording_id and note besides."})
        try:
            label, ending = lib.clean_name(body.get("name"))
        except FileTypeNotAllowed as e:
            return httpx.Response(415, json={"error": "type_not_allowed", "message": e.message})
        except ExtError as e:
            return httpx.Response(422, json={"error": "bad_request", "message": e.message})
        if ending != "pdf":
            return httpx.Response(415, json={"error": "type_not_allowed", "message": "offer_pdf makes a PDF. Name the file with the ending .pdf."})
        if len(body["markdown"]) > lib.RENDER_MAX_CHARS:
            return httpx.Response(413, json={"error": "too_big", "message": f"The Markdown is over {lib.RENDER_MAX_CHARS} characters."})
        pdf = b"%PDF-1.4\n% A fake PDF from the test harness. The Markdown follows as text.\n" + body["markdown"].encode("utf-8") + b"\n%%EOF\n"
        return self._accept(label, pdf, body.get("recording_id"), body.get("note", ""))

    def _accept(self, name, data: bytes, rec, note) -> httpx.Response:
        try:
            prep, raw = lib.prepare(name, data, None)
            note = lib.check_note(note)
        except FileTooBig as e:
            return httpx.Response(413, json={"error": "too_big", "message": e.message})
        except FileTypeNotAllowed as e:
            return httpx.Response(415, json={"error": "type_not_allowed", "message": e.message})
        except FileBadContent as e:
            return httpx.Response(422, json={"error": "bad_content", "message": e.message})
        except ExtError as e:
            return httpx.Response(422, json={"error": "bad_request", "message": e.message})
        if rec is not None and not self._may_read(rec):
            return httpx.Response(403, json={"error": "recording_not_allowed", "message": "This extension may not read that recording."})
        if self.files_per_day and self._today >= self.files_per_day:  # 0 is no limit
            status, payload = _FAILS["too_many"]
            return httpx.Response(status, json=payload)
        if self.space_bytes and sum(f.size for f in self.offered) + prep.size > self.space_bytes:
            status, payload = _FAILS["full"]
            return httpx.Response(status, json=payload)
        fid = f"fake-file-{len(self.offered) + 1}"
        self.offered.append(FakeFile(fid, prep.label, prep.ending, prep.content_type, prep.size, rec, note, raw))
        self._today += 1
        return httpx.Response(200, json={"id": fid, "name": prep.label, "content_type": prep.content_type, "size": prep.size, "recording_id": rec,
                                         "expires_at": None if self.keep_days == 0 else limits.ends_at(dt.datetime.now(dt.timezone.utc), self.keep_days).isoformat()})
