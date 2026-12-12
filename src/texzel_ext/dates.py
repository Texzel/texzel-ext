"""Date helpers: read ISO dates, move a time to another time zone, and list the dates of a repeat rule.

A repeat rule keeps the wall clock of its start. "Every day at 09:00 in New York" is 09:00 in New York before and after a change of the clock, so the UTC hour changes
and the local hour does not. A time that the clock skips (02:30 on the day the clock goes forward) moves to the first time after the gap. A time that happens twice
(01:30 on the day the clock goes back) is the first one. Limits keep a hostile rule from hanging a handler: a range of at most 10 years, at most 2,000 dates, and no rule
that repeats by the hour or faster.

```python
from texzel_ext import dates

start = dates.parse("2026-03-01T09:00:00", tz="America/New_York")
dates.repeat("FREQ=DAILY;COUNT=10", start, after=start, before=dates.parse("2026-04-01T00:00:00Z"))
```
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dateutil import rrule
from dateutil.tz import resolve_imaginary

__all__ = ["MAX_OCCURRENCES", "MAX_RANGE_DAYS", "parse", "parse_date", "repeat", "to_zone", "zone"]

MAX_RANGE_DAYS = 3660
MAX_OCCURRENCES = 2000
MAX_RULE_CHARS = 500
_ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}")
_ALLOWED = ("DAILY", "WEEKLY", "MONTHLY", "YEARLY")
# The numbers of a rule and what each may be: (lowest, highest, may be 0)
_NUMBERS = {"BYMONTH": (1, 12, False), "BYMONTHDAY": (-31, 31, False), "BYYEARDAY": (-366, 366, False), "BYWEEKNO": (-53, 53, False), "BYSETPOS": (-366, 366, False),
            "BYHOUR": (0, 23, True), "BYMINUTE": (0, 59, True), "BYSECOND": (0, 60, True), "INTERVAL": (1, 10_000, False), "COUNT": (0, 1_000_000, True)}
_DAYS_IN_MONTH = {1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}


def zone(name: str) -> ZoneInfo:
    """The time zone with this IANA name (`Europe/Paris`, `UTC`). Raises `ValueError` for a name that is not one."""
    if not isinstance(name, str) or len(name) > 64 or not _ZONE.fullmatch(name):
        raise ValueError(f"{str(name)[:40]!r} is not a time zone name. Use a name such as Europe/Paris.")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(f"{name!r} is not a time zone that Texzel knows.") from None


def _attach(wall: datetime, tz) -> datetime:
    """A wall clock time in `tz`. A time that the clock skips moves to the first time after the gap."""
    return resolve_imaginary(wall.replace(tzinfo=tz))


def parse(text: str, *, tz: str | None = None) -> datetime:
    """Read an ISO 8601 date or date and time (`2026-12-12`, `2026-12-12T09:30`, `2026-12-12T09:30:00Z`, `2026-12-12T09:30:00+05:30`). A date alone is midnight.
    A time with no offset is in the zone `tz` when you give one, and stays naive when you do not. Raises `ValueError` with a plain message."""
    if not isinstance(text, str) or not 4 <= len(text.strip()) <= 64:
        raise ValueError("A date is ISO 8601 text such as 2026-12-12 or 2026-12-12T09:30:00Z.")
    try:
        value = datetime.fromisoformat(text.strip())
    except ValueError:
        raise ValueError(f"{text.strip()[:40]!r} is not an ISO 8601 date. Use a form such as 2026-12-12T09:30:00Z.") from None
    if value.tzinfo is None and tz:
        return _attach(value, zone(tz))
    return value


def parse_date(text: str) -> date:
    """Read an ISO 8601 date (`2026-12-12`). A date and time gives its date."""
    return parse(text).date()


def to_zone(value: datetime, name: str) -> datetime:
    """The same moment in the zone `name`. A time with no zone is read as UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(zone(name))


def _rule_parts(rule: str) -> dict[str, str]:
    text = rule.strip()
    if len(text) > MAX_RULE_CHARS or "\n" in text or "\r" in text:
        raise ValueError("A repeat rule is one line of at most 500 characters.")
    if text.upper().startswith("RRULE:"):
        text = text[6:]
    parts: dict[str, str] = {}
    for item in text.split(";"):
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise ValueError("A repeat rule is a list such as FREQ=WEEKLY;BYDAY=MO.")
        parts[key.strip().upper()] = value.strip()
    if parts.get("FREQ", "").upper() not in _ALLOWED:
        raise ValueError("A repeat rule needs FREQ of DAILY, WEEKLY, MONTHLY or YEARLY. Rules by the hour or faster are not supported.")
    for key, (low, high, zero) in _NUMBERS.items():
        if key in parts:
            try:
                values = [int(v) for v in parts[key].split(",")]
            except ValueError:
                raise ValueError(f"This repeat rule has a {key} that is not a number.") from None
            if any(not low <= v <= high or (v == 0 and not zero) for v in values):
                raise ValueError(f"This repeat rule has a {key} that is out of range.")
    return parts


def _never_matches(parts: dict[str, str]) -> bool:
    """A month and a day of the month that never meet (the 30th of February) make a rule that searches to the year 9999 and finds nothing."""
    months, days = parts.get("BYMONTH"), parts.get("BYMONTHDAY")
    if not months or not days or "BYYEARDAY" in parts:
        return False
    try:
        ms = {int(m) for m in months.split(",")}
        ds = [int(d) for d in days.split(",")]
    except ValueError:
        return False
    return all(d > 0 and all(d > _DAYS_IN_MONTH.get(m, 31) for m in ms) for d in ds)


def _wall_until(text: str, tz) -> str:
    """UNTIL as a wall clock time in `tz`. The rule is run on wall clock times, so a UTC UNTIL is moved into the zone of the start."""
    def one(m: re.Match) -> str:
        v = m.group(1)
        if re.fullmatch(r"\d{8}", v):
            return f"UNTIL={v}T235959"
        if v.endswith("Z"):
            when = datetime.strptime(v[:-1], "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc).astimezone(tz)
            return "UNTIL=" + when.strftime("%Y%m%dT%H%M%S")
        return f"UNTIL={v}"
    return re.sub(r"UNTIL=([0-9TZ]+)", one, text, flags=re.IGNORECASE)


def repeat(rule: str, start: datetime, *, after: datetime, before: datetime, limit: int = 500, tz: str | None = None, exclude: Iterable[datetime] = ()) -> list[datetime]:
    """The times of a repeat rule (an iCal RRULE such as `FREQ=WEEKLY;BYDAY=MO,WE;COUNT=10`) that start from `start` and fall from `after` up to `before`.

    The zone is that of `start` (or `tz`, or UTC for a naive `start`), and the wall clock holds over a change of the clock (see the top of this module). `exclude`
    holds the times to leave out (an iCal EXDATE). `limit` is at most 2,000. Raises `ValueError` for a rule that is not valid, repeats by the hour or faster, or never
    matches a date, and for a range of more than 3,660 days."""
    parts = _rule_parts(rule)
    if _never_matches(parts):
        raise ValueError("This repeat rule never matches a date.")
    limit = max(0, min(int(limit), MAX_OCCURRENCES))
    zinfo = zone(tz) if tz else (start.tzinfo or timezone.utc)

    def local(d: datetime) -> datetime:
        return (d if d.tzinfo else d.replace(tzinfo=zinfo)).astimezone(zinfo).replace(tzinfo=None)

    wall_start, wall_after, wall_before = local(start), local(after), local(before)
    if wall_before < wall_after:
        raise ValueError("The range ends before it starts.")
    if not limit:
        return []
    if (wall_before - wall_after) > timedelta(days=MAX_RANGE_DAYS):
        raise ValueError("The range is longer than 10 years. Ask for a shorter one.")
    text = rule.strip().removeprefix("RRULE:").removeprefix("rrule:")
    try:
        rr = rrule.rrulestr(_wall_until(text, zinfo), dtstart=wall_start)
    except (ValueError, KeyError, TypeError, OverflowError) as e:
        raise ValueError(f"This repeat rule is not valid: {str(e)[:100]}") from None
    skip = {_attach(local(x), zinfo).astimezone(timezone.utc) for x in exclude}
    out: list[datetime] = []
    for wall in rr.xafter(wall_after, count=limit + len(skip), inc=True):
        if wall > wall_before:
            break
        moment = _attach(wall, zinfo)
        if moment.astimezone(timezone.utc) in skip:
            continue
        out.append(moment)
        if len(out) >= limit:
            break
    return out
