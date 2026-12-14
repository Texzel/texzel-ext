"""The errors a handler raises to tell Texzel what to do (actions-and-hooks.md, Errors)."""

from __future__ import annotations


class ExtError(Exception):
    """Base of every SDK error. `kind` is the word the protocol sends and the WP-N3 workflow engine reads."""

    kind = "transient"
    http = 500

    def __init__(self, message: str = ""):
        super().__init__(message)
        self.message = message


class TryAgain(ExtError):
    """It may work later (a network error, a 5xx answer)."""

    kind = "transient"
    http = 503


class RateLimited(ExtError):
    """The service asked you to slow down. `after` is the number of seconds to wait at least."""

    kind = "rate_limited"
    http = 429

    def __init__(self, message: str = "", after: int = 60):
        super().__init__(message or f"Slow down. Try again in {after} seconds.")
        self.after = int(after)


class NeedsSignIn(ExtError):
    """The service refused the sign in."""

    kind = "auth"
    http = 401


class Refused(ExtError):
    """It will never work (a bad value, a 4xx answer)."""

    kind = "invalid"
    http = 422


class Changed(ExtError):
    """In a task connector's update: the item changed at the service. Texzel reads it, applies the rules and writes once more."""

    kind = "conflict"
    http = 409


class StateFull(ExtError):
    """`ctx.state.set` would pass 10 MB."""

    kind = "invalid"
    http = 507


class Timeout(ExtError):
    kind = "timeout"
    http = 504


class AiNotAllowed(Refused):
    """`ctx.ai.ask` was refused: the manifest has no `permissions.ai`, the owner paused it, or the token has no right to it."""


class AiTooLong(Refused):
    """The prompt, the system text, the schema or the answer size is over the limit (see `texzel_ext.ai`)."""


class AiLimitReached(RateLimited):
    """The daily limit of requests or tokens is used. `resets_at` is when the next day starts, in the owner's time zone (ISO 8601 with offset). `after` counts the seconds."""

    def __init__(self, message: str = "", after: int = 3600, resets_at: str = ""):
        super().__init__(message or "The daily limit for the AI model is used up.", after=after)
        self.resets_at = str(resets_at)


class AiModelOff(TryAgain):
    """There is no model to ask now: none is set, the owner's data level does not allow it, or it is busy with the owner's own work. Try again later."""


class AiTimeout(Timeout):
    """The model did not answer in time."""


class AiBadAnswer(TryAgain):
    """The answer did not match the schema that was given."""


class FileNotAllowed(Refused):
    """`ctx.files.offer` was refused: the manifest has no `files:offer` in `permissions.data`, the recording is one that the extension may not read, or the owner turned the extension off."""


class FileTooBig(Refused):
    """The file is over 20 MB."""


class FileTypeNotAllowed(Refused):
    """The ending of the name is not on the list of types (html, svg and zip never are), or the content type does not fit the ending."""


class FileBadContent(Refused):
    """The bytes do not fit the type: the first bytes, the text, or the parts of an Office file. A macro enabled Office file is refused with this error too."""


class FileLimitReached(RateLimited):
    """The extension made too many files today. `resets_at` is when the next day starts, in the owner's time zone (ISO 8601 with offset). `after` counts the seconds."""

    def __init__(self, message: str = "", after: int = 3600, resets_at: str = ""):
        super().__init__(message or "This extension made too many files today.", after=after)
        self.resets_at = str(resets_at)


class FileFull(Refused):
    """The extension uses all of its space for files. Files go away after a time, and the owner can delete them."""


class MailNotAllowed(Refused):
    """`ctx.mail.send` was refused: the manifest has no `mail:send` in `permissions.data`, or the owner paused email for this extension."""


class MailNotSetUp(TryAgain):
    """The owner has not set up email on the server (or turned it off). Try again later."""


class MailLimitReached(RateLimited):
    """The extension sent as many mails today as the owner allows. `resets_at` is when the next day starts, in the owner's time zone (ISO 8601 with offset). `after` counts the seconds."""

    def __init__(self, message: str = "", after: int = 3600, resets_at: str = ""):
        super().__init__(message or "This extension sent as many mails today as the owner allows.", after=after)
        self.resets_at = str(resets_at)


class MailTooBig(Refused):
    """The subject, the text or the markdown is over its limit (see `texzel_ext.mail`)."""


class MailDataLevel(TryAgain):
    """The owner's setting "Where your data can go" does not allow email to the mail server of the owner now. The owner can change it."""


class MailTryAgain(TryAgain):
    """Too many mails of this extension are waiting, or the server was busy. Try again later."""


class TransferNotAllowed(Refused):
    """`ctx.transfer` was refused: no `audio:read` in the manifest, a recording that the extension may not read (in Trash, purged, held, blocked or with no audio), a host that the owner did
    not approve, the data level of the owner, or the owner paused or removed it. Do not retry."""


class TransferBadRequest(Refused):
    """The request is not valid: the method, the address (user info, a space, a host that is not a name), a header that may not be set, the body or the range."""


class TransferBusy(TryAgain):
    """Too many transfers run now for this extension or for the server, or the server is still preparing the audio of a long recording (`ctx.transfer.info`). Try again after `after` seconds."""

    def __init__(self, message: str = "", after: int = 5):
        super().__init__(message)
        self.after = int(after)


class TransferLimitReached(RateLimited):
    """The daily total of bytes is used. `resets_at` is when the next day starts, in the owner's time zone (ISO 8601 with offset). `after` counts the seconds."""

    def __init__(self, message: str = "", after: int = 3600, resets_at: str = ""):
        super().__init__(message or "The daily limit for transfers is used up.", after=after)
        self.resets_at = str(resets_at)


# The WP-N3 error kinds (build contract H5).
KINDS = {"TryAgain": "transient", "RateLimited": "rate_limited", "NeedsSignIn": "auth", "Refused": "invalid", "Timeout": "timeout", "Changed": "conflict", "StateFull": "invalid",
         "AiNotAllowed": "invalid", "AiTooLong": "invalid", "AiLimitReached": "rate_limited", "AiModelOff": "transient", "AiTimeout": "timeout", "AiBadAnswer": "transient",
         "FileNotAllowed": "invalid", "FileTooBig": "invalid", "FileTypeNotAllowed": "invalid", "FileBadContent": "invalid", "FileLimitReached": "rate_limited", "FileFull": "invalid",
         "MailNotAllowed": "invalid", "MailNotSetUp": "transient", "MailLimitReached": "rate_limited", "MailTooBig": "invalid", "MailDataLevel": "transient", "MailTryAgain": "transient",
         "TransferNotAllowed": "invalid", "TransferBadRequest": "invalid", "TransferBusy": "transient", "TransferLimitReached": "rate_limited"}


class NoticeNotAllowed(AssertionError):
    """`ctx.notice` was called and the manifest has no `permissions.notices`."""


class UnexpectedRequest(AssertionError):
    """The harness got a request that no answer was set for."""


class BlockedHost(AssertionError):
    """A request to a host that `permissions.network` does not name."""


class SchemaError(AssertionError):
    """A value does not match a schema. `.path` is the JSON Pointer of the field."""

    def __init__(self, message: str, path: str = ""):
        super().__init__(message)
        self.path = path
