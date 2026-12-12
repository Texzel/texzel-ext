"""iCal helpers: read the events of a calendar file with repeats, exceptions and time zones, and write one event or task.

`read` gives the events that fall in a range as plain `Event` values, with each repeat of a repeating event as its own value. A repeat keeps the wall clock of its
event over a change of the clock (see `texzel_ext.dates`), `EXDATE` dates are left out, `RDATE` dates are added, and an edited copy of one repeat (`RECURRENCE-ID`)
replaces that repeat. Limits keep a hostile file from hanging a handler: 5 MB of text, 20 levels of nesting, 5,000 events, a range of at most 10 years, and a time
limit that stops the read with `CalendarTooBig`.

```python
from texzel_ext import dates, ical

events = ical.read(text, after=dates.parse("2026-12-01T00:00:00Z"), before=dates.parse("2027-01-01T00:00:00Z"))
body = ical.write_event("Call Priya", dates.parse("2026-12-14T10:00:00", tz="Europe/Paris"), rule="FREQ=WEEKLY;COUNT=4")
```
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from icalendar import Calendar, Event as _Event, Timezone, Todo as _Todo, vRecur

from . import dates

__all__ = ["CalendarTooBig", "Event", "MAX_BYTES", "MAX_EVENTS", "read", "write_event", "write_task"]

MAX_BYTES = 5_000_000
MAX_EVENTS = 5000
MAX_DEPTH = 20
MAX_RESULTS = 5000
_UID = re.compile(r"[A-Za-z0-9@._:+=-]{1,200}")


class CalendarTooBig(ValueError):
    """The calendar is too big, too deep or too slow to read."""


@dataclass(frozen=True)
class Event:
    """One event, or one repeat of a repeating event. `start` and `end` are aware times, or dates for an all day event (`all_day` is True and `end` is the day after
    the last day, as in iCal). `rule` is the repeat rule of the event it came from, and `status` is the iCal status (`CONFIRMED`, `TENTATIVE`, `CANCELLED` or empty)."""

    uid: str
    summary: str
    start: datetime | date
    end: datetime | date
    all_day: bool = False
    description: str = ""
    location: str = ""
    status: str = ""
    rule: str = ""


def _check(text: str | bytes) -> str:
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not isinstance(text, str):
        raise ValueError("A calendar is text.")
    if len(text) > MAX_BYTES:
        raise CalendarTooBig("This calendar is larger than 5 MB, so Texzel does not read it.")
    depth = 0
    for line in text.splitlines():
        head = line[:6].upper()
        if head == "BEGIN:":
            depth += 1
            if depth > MAX_DEPTH:
                raise CalendarTooBig("This calendar has parts inside parts more than 20 levels deep, so Texzel does not read it.")
        elif head[:4] == "END:":
            depth = max(0, depth - 1)
    return text


def _parse(text: str) -> Calendar:
    try:
        cal = Calendar.from_ical(text)
    except (ValueError, KeyError, IndexError, TypeError, RecursionError) as e:
        raise ValueError(f"This is not an iCal file: {str(e)[:100]}") from None
    if not isinstance(cal, Calendar):
        raise ValueError("This is not an iCal file.")
    return cal


def _zone_of(value: datetime, tz) -> datetime:
    return value if value.tzinfo else dates._attach(value, tz)


def _instant(value: datetime | date, tz) -> datetime:
    if isinstance(value, datetime):
        return _zone_of(value, tz).astimezone(timezone.utc)
    return dates._attach(datetime(value.year, value.month, value.day), tz).astimezone(timezone.utc)


def _each(prop) -> list:
    """The values of a property that may be one value, a list of them, or an `RDATE` or `EXDATE` list."""
    out = []
    for p in prop if isinstance(prop, list) else ([prop] if prop is not None else []):
        for d in (p.dts if hasattr(p, "dts") else [p]):
            v = d.dt if hasattr(d, "dt") else d
            out.append(v[0] if isinstance(v, tuple) else v)
    return out


def _text(comp, name: str) -> str:
    v = comp.get(name)
    return str(v) if v is not None else ""


def read(text: str | bytes, *, after: datetime, before: datetime, limit: int = 1000, tz: str = "UTC", max_seconds: float = 5.0, clock: Callable[[], float] = time.monotonic) -> list[Event]:
    """The events of an iCal text that overlap the range from `after` up to `before`, in time order, with every repeat as its own `Event`. `tz` is the zone of a time with
    no zone and of an all day event, when a range is compared. `limit` is at most 5,000. Raises `ValueError` for text that is not iCal, and `CalendarTooBig` (a
    `ValueError`) for a file over the limits."""
    zinfo = dates.zone(tz)
    if after.tzinfo is None:
        after = dates._attach(after, zinfo)
    if before.tzinfo is None:
        before = dates._attach(before, zinfo)
    if before < after:
        raise ValueError("The range ends before it starts.")
    if before - after > timedelta(days=dates.MAX_RANGE_DAYS):
        raise ValueError("The range is longer than 10 years. Ask for a shorter one.")
    limit = max(0, min(int(limit), MAX_RESULTS))
    cal = _parse(_check(text))
    try:
        comps = [c for c in cal.walk("VEVENT")]
    except RecursionError:
        raise CalendarTooBig("This calendar has parts inside parts that are too deep, so Texzel does not read it.") from None
    if len(comps) > MAX_EVENTS:
        raise CalendarTooBig("This calendar has more than 5,000 events, so Texzel does not read it.")
    deadline = clock() + max_seconds
    replaced: set[tuple[str, datetime]] = set()
    for c in comps:
        if c.get("RECURRENCE-ID") is not None:
            replaced.add((_text(c, "UID"), _instant(c.decoded("RECURRENCE-ID"), zinfo)))
    out: list[Event] = []
    for c in comps:
        if clock() > deadline:
            raise CalendarTooBig("This calendar has too many repeat rules to read in time. Ask for a shorter range.")
        if c.get("DTSTART") is None:
            continue
        try:
            out += _expand(c, after, before, max(0, limit - len(out)) or 1, zinfo, replaced)
        except CalendarTooBig:
            raise
        except (ValueError, TypeError, AttributeError, KeyError, OverflowError, IndexError):
            continue  # an event that cannot be read (a bad date, a rule by the hour) is left out, and the others are still read
    out.sort(key=lambda e: _instant(e.start, zinfo))
    return out[:limit]


def _expand(c, after: datetime, before: datetime, limit: int, zinfo, replaced: set) -> list[Event]:
    uid = _text(c, "UID")
    start = c.decoded("DTSTART")
    all_day = not isinstance(start, datetime)
    wall = datetime(start.year, start.month, start.day, tzinfo=zinfo) if all_day else _zone_of(start, zinfo)
    if c.get("DTEND") is not None:
        end = c.decoded("DTEND")
        span = (_instant(end, zinfo) - _instant(start, zinfo))
    elif c.get("DURATION") is not None:
        span = c.decoded("DURATION")
    else:
        span = timedelta(days=1) if all_day else timedelta(0)
    span = max(span, timedelta(0))
    rules = c.get("RRULE")
    rules = rules if isinstance(rules, list) else ([rules] if rules is not None else [])
    skip = [_zone_of(x, zinfo) if isinstance(x, datetime) else dates._attach(datetime(x.year, x.month, x.day), zinfo) for x in _each(c.get("EXDATE"))]
    starts: list[datetime] = []
    text_rule = ""
    for r in rules:
        text_rule = r.to_ical().decode()
        starts += dates.repeat(text_rule, wall, after=after - span, before=before, limit=limit, exclude=skip)
    if not rules:
        starts.append(wall)
    starts += [_zone_of(x, zinfo) if isinstance(x, datetime) else dates._attach(datetime(x.year, x.month, x.day), zinfo) for x in _each(c.get("RDATE"))]
    out = []
    seen = set()
    skip_keys = {x.astimezone(timezone.utc) for x in skip}
    for s in sorted(starts, key=lambda d: d.astimezone(timezone.utc)):
        key = s.astimezone(timezone.utc)
        if key in seen or key in skip_keys or (uid, key) in replaced and c.get("RECURRENCE-ID") is None:
            continue
        seen.add(key)
        e = (key + span).astimezone(s.tzinfo)  # the length is an exact time, so a change of the clock in between does not stretch it
        if not (e > after and s < before or s == e and after <= s < before):
            continue
        out.append(Event(uid, _text(c, "SUMMARY"), s.date() if all_day else s, e.date() if all_day else e, all_day, _text(c, "DESCRIPTION"), _text(c, "LOCATION"),
                         _text(c, "STATUS").upper(), text_rule))
        if len(out) >= limit:
            break
    return out


def _stamp(now: datetime | None) -> datetime:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc)


def _calendar() -> Calendar:
    cal = Calendar()
    cal.add("prodid", "-//Texzel//texzel-ext//EN")
    cal.add("version", "2.0")
    return cal


def _uid(uid: str | None) -> str:
    uid = uid or f"{uuid.uuid4()}@texzel"
    if not _UID.fullmatch(uid):
        raise ValueError("An event id has letters, digits and . _ : + = - @ only, and at most 200 characters.")
    return uid


def _time(cal: Calendar, comp, name: str, value: datetime | date, zones: set[str]) -> None:
    """Put a start, an end or a due time on `comp`: a date stays a date, a time in a named zone keeps it (with its definition), any other time becomes UTC."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Give a time with a time zone. Use dates.parse(text, tz='Europe/Paris').")
        key = value.tzinfo.key if isinstance(value.tzinfo, ZoneInfo) else None
        if key and key != "UTC" and dates._ZONE.fullmatch(key):
            if key not in zones:
                zones.add(key)
                cal.add_component(Timezone.from_tzid(key))
        else:
            value = value.astimezone(timezone.utc)
    comp.add(name, value)


def write_event(summary: str, start: datetime | date, end: datetime | date | None = None, *, uid: str | None = None, description: str = "", location: str = "",
                rule: str | None = None, exclude: Iterable[datetime | date] = (), now: datetime | None = None) -> str:
    """One event as the text of an iCal file. `start` is a time with a zone, or a date for an all day event. `end` is the end (for a date, the day after the last
    day), and defaults to one hour later, or one day later for a date. `rule` is a repeat rule such as `FREQ=WEEKLY;COUNT=4` (not by the hour or faster), and `exclude`
    lists the repeats to leave out. Line breaks and commas in the text are escaped, so a text cannot add a property to the file."""
    cal, zones = _calendar(), set()
    ev = _Event()
    ev.add("uid", _uid(uid))
    ev.add("dtstamp", _stamp(now))
    ev.add("summary", summary)
    if description:
        ev.add("description", description)
    if location:
        ev.add("location", location)
    all_day = not isinstance(start, datetime)
    end = end or (start + timedelta(days=1) if all_day else start + timedelta(hours=1))
    _time(cal, ev, "dtstart", start, zones)
    _time(cal, ev, "dtend", end, zones)
    if rule:
        dates._rule_parts(rule)
        ev.add("rrule", vRecur.from_ical(rule.strip().removeprefix("RRULE:")))
    for x in exclude:
        _time(cal, ev, "exdate", x, zones)
    cal.add_component(ev)
    return cal.to_ical().decode("utf-8")


def write_task(summary: str, *, due: datetime | date | None = None, uid: str | None = None, description: str = "", done: bool = False, priority: int | None = None,
               now: datetime | None = None) -> str:
    """One task (a VTODO) as the text of an iCal file. `due` is a time with a zone or a date. `priority` is 1 (highest) to 9."""
    cal, zones = _calendar(), set()
    todo = _Todo()
    todo.add("uid", _uid(uid))
    todo.add("dtstamp", _stamp(now))
    todo.add("summary", summary)
    if description:
        todo.add("description", description)
    if due is not None:
        _time(cal, todo, "due", due, zones)
    if priority is not None:
        if not 1 <= int(priority) <= 9:
            raise ValueError("A priority is a number from 1 to 9.")
        todo.add("priority", int(priority))
    todo.add("status", "COMPLETED" if done else "NEEDS-ACTION")
    cal.add_component(todo)
    return cal.to_ical().decode("utf-8")
