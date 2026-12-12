"""`ctx.recordings`: one recording with its summary, tasks and transcript, as typed values or as one Markdown text.

It is built on the route that already exists, `GET /api/v1/recordings/{id}`, which the `transcript:read` permission opens. It adds no route and no permission.

```python
@ext.on("recording.processed")
def on_processed(ctx, event):
    rec = ctx.recordings.get(event.payload["recording_id"])      # a Recording, or None when there is no such recording
    body = ctx.recordings.markdown(event.payload["recording_id"])  # the same as one Markdown text
```
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from .errors import RateLimited, Refused, TryAgain

__all__ = ["Recording", "RecordingLine", "RecordingTask", "Recordings"]

_ID = re.compile(r"[A-Za-z0-9_-]{1,100}")


@dataclass(frozen=True)
class RecordingTask:
    """A task of the recording. `due` is the text the owner wrote (a date or empty)."""

    id: str
    text: str
    owner: str = ""
    due: str = ""
    done: bool = False
    confirmed: bool = False


@dataclass(frozen=True)
class RecordingLine:
    """One line of the transcript. `start_ms` is the time from the start of the recording, `speaker` is the label and `speaker_name` the name when it is known."""

    text: str
    start_ms: int = 0
    speaker: str = ""
    speaker_name: str = ""
    language: str = ""


@dataclass(frozen=True)
class Recording:
    """A recording as `GET /api/v1/recordings/{id}` gives it. `started_at` is an ISO 8601 text."""

    id: str
    title: str = ""
    summary: str = ""
    started_at: str = ""
    duration_ms: int = 0
    tags: tuple[str, ...] = ()
    state: str = ""
    tasks: tuple[RecordingTask, ...] = ()
    lines: tuple[RecordingLine, ...] = ()

    def markdown(self) -> str:
        """The title, the date and length, the tags, the summary, the tasks as check boxes, and the transcript, as one Markdown text."""
        out = [f"# {self.title.strip() or 'Untitled recording'}"]
        facts = ", ".join(x for x in (self.started_at[:16].replace("T", " "), _clock(self.duration_ms) if self.duration_ms else "") if x)
        if facts:
            out.append(facts)
        if self.tags:
            out.append("Tags: " + ", ".join(self.tags))
        if self.summary.strip():
            out += ["## Summary", self.summary.strip()]
        if self.tasks:
            out += ["## Tasks", "\n".join(f"- [{'x' if t.done else ' '}] {t.text}" + _task_tail(t) for t in self.tasks)]
        if self.lines:
            out += ["## Transcript", "\n\n".join(_line(ln) for ln in self.lines)]
        return "\n\n".join(out) + "\n"


def _clock(ms: int) -> str:
    s = max(0, int(ms)) // 1000
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _task_tail(t: RecordingTask) -> str:
    bits = [b for b in (t.owner, f"due {t.due}" if t.due else "") if b]
    return f" ({', '.join(bits)})" if bits else ""


def _line(ln: RecordingLine) -> str:
    who = ln.speaker_name or ln.speaker
    return f"**{who}** [{_clock(ln.start_ms)}] {ln.text}" if who else f"[{_clock(ln.start_ms)}] {ln.text}"


def _recording(raw: dict[str, Any]) -> Recording:
    names = raw.get("speaker_names") or {}
    return Recording(
        id=str(raw.get("id", "")), title=str(raw.get("title") or ""), summary=str(raw.get("summary") or ""), started_at=str(raw.get("started_at") or ""),
        duration_ms=int(raw.get("duration_ms") or 0), tags=tuple(str(t) for t in (raw.get("tags") or [])), state=str(raw.get("state") or ""),
        tasks=tuple(RecordingTask(str(t.get("id", "")), str(t.get("text") or ""), str(t.get("owner") or ""), str(t.get("due") or ""), bool(t.get("done")), bool(t.get("confirmed")))
                    for t in raw.get("tasks") or []),
        lines=tuple(RecordingLine(str(ln.get("text") or ""), int(ln.get("t_ms") or 0), str(ln.get("speaker") or ""), str(ln.get("speaker_name") or names.get(str(ln.get("speaker"))) or ""),
                                  str(ln.get("language") or "")) for ln in raw.get("lines") or []))


class Recordings:
    """`ctx.recordings`. It needs `transcript:read` in `permissions.data`. It reads through `ctx.api`, so the API of the owner holds it to that scope."""

    def __init__(self, api: Any):
        self.api = api

    def get(self, recording_id: str) -> Recording | None:
        """The recording, or None when there is no such recording. Raises `Refused` for an id that is not a recording id, and for a missing permission."""
        if not isinstance(recording_id, str) or not _ID.fullmatch(recording_id):
            raise Refused("This is not a recording id. It has letters, digits, dashes and underscores only.")
        r = self.api.get("/api/v1/recordings/" + quote(recording_id, safe=""))
        if r.status_code == 404:
            return None
        if r.status_code == 403:
            raise Refused("Recordings are closed to this extension. Add transcript:read to permissions.data.")
        if r.status_code == 429:
            from .web import retry_after
            raise RateLimited(after=retry_after(r.headers.get("retry-after")))
        if r.status_code >= 500:
            raise TryAgain(f"Texzel answered {r.status_code}.")
        if r.status_code >= 400:
            raise Refused(f"Texzel refused the request for the recording ({r.status_code}).")
        return _recording(r.json())

    def markdown(self, recording_id: str) -> str | None:
        """`get(recording_id).markdown()`, or None when there is no such recording."""
        rec = self.get(recording_id)
        return rec.markdown() if rec else None
