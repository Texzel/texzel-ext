"""`ctx.mail`: send an email to the owner, and only to the owner (the `mail:send` data scope).

```python
@ext.on("recording.processed")
def on_processed(ctx, event):
    mail_id = ctx.mail.send("Standup notes are ready", "The notes are in Texzel.", markdown="**Standup** notes are *ready*.")
```

The receiver is never a parameter. The server takes the address of the owner from its own settings, and the SDK has no field for a receiver, a copy, a blind copy, a reply
address, a sender, a header or an attachment. A call returns an id at once: the server sends the mail in the background, tries again a few times when the mail server is
slow, and deletes the body as soon as the mail is sent or given up.

What the server adds, and what an extension cannot change:

* The subject starts with `[Extension: <name>]`, and the mail has a line at the top and a footer that say which extension wrote it. A mail cannot pose as the server itself.
* The HTML part is made by the server from `markdown`. HTML in the Markdown is shown as text. There are no pictures, fonts or styles from outside.
* A link is live only when it goes to the owner's own server, or to a host that this extension may reach (`permissions.network`). Any other link is shown as text that a mail
  program does not turn into a link. The same holds for the plain text part.
"""

from __future__ import annotations

from typing import Any

from .errors import MailDataLevel, MailLimitReached, MailNotAllowed, MailNotSetUp, MailTooBig, MailTryAgain, Refused, TryAgain

__all__ = ["Mail", "check_request"]

DEFAULT_PER_DAY = 10  # the daily number of mails that a new extension may send. The owner changes it on the page of the extension: no top, and 0 means no limit.
MAX_SUBJECT_CHARS = 200
MAX_TEXT_CHARS = 20_000
MAX_MARKDOWN_CHARS = 40_000
MAX_WAITING = 20  # mails of one extension that may wait at the same time
ROUTE = "/api/v1/ext-mail/send"
SCOPE = "mail:send"


def check_request(subject: Any, text: Any, markdown: Any = None) -> None:
    """The size and shape rules of one mail, the same on the server and in the harness. Raises `MailTooBig` or `Refused`. The server also cleans the subject (line breaks
    and other control characters become spaces), so a subject that holds a line break is not an error."""
    if not isinstance(subject, str) or not subject.strip():
        raise Refused("The subject must be text and cannot be empty.")
    if not isinstance(text, str) or not text.strip():
        raise Refused("The text must be text and cannot be empty.")
    if markdown is not None and not isinstance(markdown, str):
        raise Refused("The markdown must be text, or None.")
    if len(subject) > MAX_SUBJECT_CHARS:
        raise MailTooBig(f"The subject is over {MAX_SUBJECT_CHARS} characters.")
    if len(text) > MAX_TEXT_CHARS:
        raise MailTooBig(f"The text is over {MAX_TEXT_CHARS} characters.")
    if markdown is not None and len(markdown) > MAX_MARKDOWN_CHARS:
        raise MailTooBig(f"The markdown is over {MAX_MARKDOWN_CHARS} characters.")


class Mail:
    """`ctx.mail` (the `mail:send` scope). One method, `send`."""

    def __init__(self, api: Any):
        self.api = api

    def send(self, subject: str, text: str, markdown: str | None = None) -> str:
        """Send one email to the owner. Gives back an id; the mail is sent in the background. Raises:

        * `MailNotAllowed`: no `mail:send` in `permissions.data`, or the owner paused it. Do not retry.
        * `MailNotSetUp`: the owner has not set up email yet. Try again later.
        * `MailLimitReached`: the daily limit is used. `resets_at` says when the next day starts.
        * `MailTooBig`: the subject, the text or the markdown is over a limit.
        * `MailDataLevel`: the owner's setting "Where your data can go" does not allow email to that mail server now.
        * `MailTryAgain`: too many mails of this extension are waiting, or the server was busy.
        """
        check_request(subject, text, markdown)
        body: dict[str, Any] = {"subject": subject, "text": text}
        if markdown is not None:
            body["markdown"] = markdown
        r = self.api.post(ROUTE, json=body)
        if r.status_code != 200:
            raise _error_of(r)
        try:
            answer = r.json()
            return str(answer["id"])
        except (ValueError, KeyError, TypeError) as e:
            raise TryAgain("The server sent an answer that Texzel could not read.") from e


def _error_of(r) -> Exception:
    """The SDK error for an answer of the server. The server writes its own plain words, so the text is safe to show. It never holds a password, a host or an address."""
    try:
        j = r.json()
        if not isinstance(j, dict):
            j = {}
    except ValueError:
        j = {}
    code = str(j.get("error", ""))
    text = str(j.get("message", ""))[:300]
    if r.status_code == 403 or code in ("not_allowed", "paused"):
        return MailNotAllowed(text or "This extension may not send email. Add mail:send to permissions.data, or the owner paused it.")
    if r.status_code == 429 or code == "limit":
        after = j.get("after")
        return MailLimitReached(text, after=int(after) if isinstance(after, (int, float)) and not isinstance(after, bool) else 3600, resets_at=str(j.get("resets_at", "")))
    if r.status_code == 413 or code == "too_big":
        return MailTooBig(text or "The mail is over a limit.")
    if code == "not_set_up":
        return MailNotSetUp(text or "The owner has not set up email yet.")
    if code == "data_level":
        return MailDataLevel(text or "The owner's setting for where data can go does not allow this email.")
    if code == "busy" or r.status_code == 503:
        return MailTryAgain(text or "The server cannot take the mail now. Try again later.")
    if r.status_code == 422:
        return Refused(text or "The request was refused.")
    if r.status_code >= 500:
        return TryAgain(f"The server answered {r.status_code}.")
    return Refused(text or f"The server refused the request ({r.status_code}).")
