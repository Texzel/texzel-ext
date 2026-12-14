"""A fake of the mail route of a Texzel server, for the test harness: `h.mail`.

```python
h = Harness(ext)
h.fire("recording.processed", recording_id="r1")
h.mail.sent                      # the mails the extension sent: id, subject, text, markdown
h.mail.last.subject              # "Standup notes are ready"
h.mail.fail("not_set_up")        # the next call fails: not_allowed, paused, not_set_up, limit, too_big, data_level, busy
h.mail.per_day = 3               # the owner's daily limit (10 on a server, until the owner changes it). 0 means no limit
h.mail.paused = True             # the owner paused email for this extension
h.mail.set_up = False            # the owner has not set up email
h.mail.next_day()                # the day changes, and the count starts again
```

No mail is sent, ever. The fake keeps the rules of the server that do not depend on the owner's machine: the sizes, the keys of the request (a receiver, a copy or a header is
refused as an unknown key), the daily limit, a paused extension and the `mail:send` scope. It does not make the HTML or the footer, and it does not check links: the server does
that (see the page about email in the extension docs).
"""

from __future__ import annotations

import json
from dataclasses import dataclass

import httpx

from .errors import ExtError
from .mail import DEFAULT_PER_DAY, MAX_WAITING, check_request

__all__ = ["FakeMail", "SentMail"]
__test__ = False

_FAILS = {
    "not_allowed": (403, {"error": "not_allowed", "message": "This extension may not send email."}),
    "paused": (403, {"error": "paused", "message": "The owner paused email for this extension."}),
    "not_set_up": (503, {"error": "not_set_up", "message": "The owner has not set up email yet."}),
    "limit": (429, {"error": "limit", "message": "The daily limit for email is used up.", "after": 3600, "resets_at": "2026-11-28T00:00:00+00:00"}),
    "too_big": (413, {"error": "too_big", "message": "The mail is over a limit."}),
    "data_level": (503, {"error": "data_level", "message": "The owner's setting for where data can go does not allow this email."}),
    "busy": (503, {"error": "busy", "message": "Too many mails of this extension are waiting. Try again later."}),
}


@dataclass(frozen=True)
class SentMail:
    id: str
    subject: str
    text: str
    markdown: str | None


class FakeMail:
    def __init__(self, manifest: dict):
        self.manifest = manifest
        self.sent: list[SentMail] = []
        self.per_day = DEFAULT_PER_DAY
        self.paused = False
        self.set_up = True
        self.waiting = 0  # how many mails of this extension wait on the server now (set it to MAX_WAITING to see `MailTryAgain`)
        self._today = 0
        self._fail: list[str] = []

    @property
    def last(self) -> SentMail:
        return self.sent[-1]

    def fail(self, what: str) -> "FakeMail":
        """The next call fails with the answer of the server for `what`: one of not_allowed, paused, not_set_up, limit, too_big, data_level, busy."""
        if what not in _FAILS:
            raise ValueError(f"fail() takes one of {', '.join(_FAILS)}.")
        self._fail.append(what)
        return self

    def next_day(self) -> None:
        self._today = 0

    def respond(self, request: httpx.Request) -> httpx.Response:
        if self._fail:
            status, payload = _FAILS[self._fail.pop(0)]
            return httpx.Response(status, json=payload)
        if "mail:send" not in ((self.manifest.get("permissions") or {}).get("data") or []):
            status, payload = _FAILS["not_allowed"]
            return httpx.Response(status, json=payload)
        if self.paused:
            status, payload = _FAILS["paused"]
            return httpx.Response(status, json=payload)
        try:
            body = json.loads(request.content or b"{}")
        except ValueError:
            return httpx.Response(422, json={"error": "bad_request", "message": "The request must be JSON."})
        if not isinstance(body, dict) or set(body) - {"subject", "text", "markdown"}:
            return httpx.Response(422, json={"error": "bad_request", "message": "Send only subject, text and markdown. The receiver is always the owner."})
        try:
            check_request(body.get("subject"), body.get("text"), body.get("markdown"))
        except ExtError as e:
            return httpx.Response(413 if e.kind == "invalid" and "over" in e.message else 422, json={"error": "too_big" if "over" in e.message else "bad_request", "message": e.message})
        if not self.set_up:
            status, payload = _FAILS["not_set_up"]
            return httpx.Response(status, json=payload)
        if self.per_day and self._today >= self.per_day:  # 0 is no limit
            status, payload = _FAILS["limit"]
            return httpx.Response(status, json=payload)
        if self.waiting >= MAX_WAITING:
            status, payload = _FAILS["busy"]
            return httpx.Response(status, json=payload)
        self._today += 1
        mid = f"fake-mail-{len(self.sent) + 1}"
        self.sent.append(SentMail(mid, body["subject"], body["text"], body.get("markdown")))
        return httpx.Response(200, json={"id": mid, "state": "queued"})
