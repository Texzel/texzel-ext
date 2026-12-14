"""The rule for a limit that the owner sets on one extension: a whole number from 0 to `LIMIT_MAX`, where 0 means no limit.

The owner sets the daily number of AI requests and tokens, the daily number of mails, the daily number of files, the space for files and the days to keep a file. None of them has a
top that Texzel chose, and 0 turns the limit off. Pause is the way to stop an extension: 0 never means stop. The server and the test harness use the same check, so a number that the
harness takes is a number that the server takes.

An extension cannot set a limit. What a manifest *asks for* (`permissions.ai_requests_per_day`) is another thing: it keeps a top (`texzel_ext.ai.MAX_ASKED_REQUESTS`) and it can never be 0.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

__all__ = ["LIMIT_MAX", "NO_LIMIT", "NO_LIMIT_WORDS", "NO_LIMIT_WORDS_FILES", "check_limit", "ends_at"]

LIMIT_MAX = 2**53 - 1  # the largest whole number that JSON holds without a change
NO_LIMIT = 0
NO_LIMIT_WORDS = "0 means no limit. To stop it, press Pause."
NO_LIMIT_WORDS_FILES = "0 means no limit. To stop it, press Disable."  # the files of an extension have no Pause: the owner disables the extension
_LAST = dt.datetime(9999, 12, 31, 23, 59, 59, tzinfo=dt.timezone.utc)


def check_limit(value: Any, what: str, words: str = NO_LIMIT_WORDS) -> int:
    """The number, or `ValueError` in plain words. A bool, a fraction, a negative number, text (an empty field too), None and a number over `LIMIT_MAX` are refused: an empty field is
    never 0, so it can never turn into no limit by mistake. `words` is the last part of the message: files have no Pause, so theirs is
    `NO_LIMIT_WORDS_FILES`."""
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, str) and not value.strip():
            raise ValueError(f"{what} is empty. Enter a whole number. {words}")
        raise ValueError(f"{what} must be a whole number from 0 to {LIMIT_MAX:,}. {words}")
    if value < 0 or value > LIMIT_MAX:
        raise ValueError(f"{what} must be a whole number from 0 to {LIMIT_MAX:,}. {words}")
    return value


def ends_at(start: dt.datetime, days: int) -> dt.datetime | None:
    """When something that begins at `start` ends after `days` days: None when `days` is 0 (it never ends). A number of days that goes past the year 9999 is cut to the last day that a
    date can hold, so a very large number is still a date and never an error."""
    if days == NO_LIMIT:
        return None
    try:
        return start + dt.timedelta(days=days)
    except OverflowError:
        return _LAST
