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


# The WP-N3 error kinds (build contract H5).
KINDS = {"TryAgain": "transient", "RateLimited": "rate_limited", "NeedsSignIn": "auth", "Refused": "invalid", "Timeout": "timeout", "Changed": "conflict", "StateFull": "invalid"}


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
