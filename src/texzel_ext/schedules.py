"""Schedules of an extension: the manifest field `schedules`, the cron text, and `More`.

The server owns the clock. It starts the extension, calls the handler of `@ext.schedule("<name>")` with a fresh token, and counts the time. This module has what the SDK and
the server share: reading the cron text with strict limits, finding the next time (right over a change of the clock), the shortest step, how a rule reads in words, the
`Run` that a handler gets, and `More`.

The cron text has five fields: minute, hour, day of month, month and day of week (0 or 7 is Sunday). Each field is `*`, a number, a list `1,3`, a range `1-5` or a step `*/15`
or `1-10/2`. No names (`MON`) and no `@daily`. When both the day of month and the day of week are given, a day that fits either one counts, as in the usual cron.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass
from zoneinfo import ZoneInfo

MIN_STEP_MINUTES = 15  # the shortest time between two runs of one schedule
MAX_SCHEDULES = 10  # the most schedules one extension may have
MAX_CRON_CHARS = 100
MAX_TITLE_CHARS = 60
MAX_CALLS = 200  # the most calls of one run: the first and 199 follow up calls (`More`)
MAX_RUN_SECONDS = 6 * 3600  # the most time from the first call of a run to the end of its last call
MAX_AFTER_SECONDS = 900  # the longest wait that `More(after=)` may ask for
NAME = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
RANGES = (("minute", 0, 59), ("hour", 0, 23), ("day of month", 1, 31), ("month", 1, 12), ("day of week", 0, 7))
_ALLOWED = re.compile(r"^[0-9*,/\- ]+$")
_ITEM = re.compile(r"^(\*|\d{1,2}(?:-\d{1,2})?)(?:/(\d{1,2}))?$")
DAYS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
UTC = dt.timezone.utc


class CronError(ValueError):
    """The cron text is wrong. The message says what, in plain words."""


@dataclass(frozen=True)
class Cron:
    text: str
    minutes: frozenset
    hours: frozenset
    days: frozenset  # day of month
    months: frozenset
    weekdays: frozenset  # 0 is Sunday
    star_dom: bool
    star_dow: bool


def _field(text: str, name: str, lo: int, hi: int) -> frozenset:
    out: set[int] = set()
    for part in text.split(","):
        m = _ITEM.match(part)
        if not m:
            raise CronError(f"The {name} field `{text}` is not valid. Use `*`, a number, a list like `1,3`, a range like `1-5` or a step like `*/15`.")
        base, step = m.group(1), int(m.group(2) or 1)
        if step < 1:
            raise CronError(f"The step in the {name} field `{text}` must be 1 or more.")
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a, b = (int(x) for x in base.split("-"))
        else:
            a = int(base)
            b = hi if m.group(2) else a
        if a < lo or b > hi:
            raise CronError(f"The {name} field `{text}` is out of range. It must be {lo} to {hi}.")
        if a > b:
            raise CronError(f"The range in the {name} field `{text}` goes backwards.")
        out.update(range(a, b + 1, step))
    return frozenset(out)


def parse(text) -> Cron:
    """Read cron text. Raises `CronError` with a plain message. Text that is too long, not text, or has a character that a cron rule never needs is refused before it is read."""
    if not isinstance(text, str):
        raise CronError("The cron rule must be text, for example `0 18 * * 5`.")
    if len(text) > MAX_CRON_CHARS:
        raise CronError(f"The cron rule has {len(text)} characters. The most is {MAX_CRON_CHARS}.")
    if not text.strip():
        raise CronError("The cron rule is empty. Use five fields, for example `0 18 * * 5`.")
    if not _ALLOWED.match(text):
        raise CronError("The cron rule may have only digits, `*`, `,`, `-`, `/` and spaces. Names such as MON and shortcuts such as @daily are not accepted.")
    parts = text.split()
    if len(parts) != 5:
        raise CronError(f"The cron rule has {len(parts)} fields. It needs 5: minute, hour, day of month, month and day of week.")
    sets = [_field(p, n, lo, hi) for p, (n, lo, hi) in zip(parts, RANGES)]
    sets[4] = frozenset(0 if d == 7 else d for d in sets[4])
    cron = Cron(" ".join(parts), *sets, star_dom=parts[2].startswith("*"), star_dow=parts[4].startswith("*"))
    if not _feasible(cron):
        raise CronError(f"The cron rule `{cron.text}` never comes due: the month has no such day.")
    return cron


def _feasible(c: Cron) -> bool:
    """A day of the month that no month in the rule has (31 February) never comes due. A rule with a day of week always does."""
    if not c.star_dow or c.star_dom:
        return True
    most = {1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}
    return any(d <= most[m] for m in c.months for d in c.days)


def _day_ok(c: Cron, d: dt.date) -> bool:
    if d.month not in c.months:
        return False
    dow_ok, dom_ok = ((d.weekday() + 1) % 7) in c.weekdays, d.day in c.days
    if c.star_dom and c.star_dow:
        return True
    if c.star_dom:
        return dow_ok
    if c.star_dow:
        return dom_ok
    return dom_ok or dow_ok


def _instants(naive: dt.datetime, zone: ZoneInfo, every_hour: bool) -> list[dt.datetime]:
    """The moments (UTC) of one wall clock time. One normally. A time that the clock skips (spring) is run once, at the moment after the jump. A time that the clock shows twice
    (autumn) is run once, the first time, unless the rule is every hour of the day: then it runs both times, so a rule of every 30 minutes keeps its pace."""
    a, b = naive.replace(tzinfo=zone, fold=0), naive.replace(tzinfo=zone, fold=1)
    ua, ub = a.astimezone(UTC), b.astimezone(UTC)
    if ua == ub:
        return [ua]
    if ua.astimezone(zone).replace(tzinfo=None) == naive:  # it exists twice
        return [ua, ub] if every_hour else [ua]
    return [ua]  # it does not exist: the moment after the jump


def next_after(cron: Cron, tz: str, t: dt.datetime) -> dt.datetime:
    """The first moment after `t` (aware) that the rule is due, in UTC. `tz` is a time zone name, the owner's."""
    zone = ZoneInfo(tz or "UTC")
    t = t.astimezone(UTC)
    cur = t.astimezone(zone).replace(tzinfo=None, second=0, microsecond=0) - dt.timedelta(hours=3)  # back far enough to see the second pass of a repeated hour
    every_hour = len(cron.hours) == 24
    slack = dt.timedelta(0) if str(zone) in ("UTC", "Etc/UTC") else dt.timedelta(hours=3)  # a zone with a changing clock can show a later moment at an earlier wall clock time
    if not slack:
        cur += dt.timedelta(hours=3)
    best: dt.datetime | None = None
    best_naive: dt.datetime | None = None
    for _ in range(400_000):
        if best_naive is not None and cur > best_naive + slack:
            return best  # type: ignore[return-value]
        if not _day_ok(cron, cur.date()):
            cur = dt.datetime.combine(cur.date() + dt.timedelta(days=1), dt.time())
        elif cur.hour not in cron.hours:
            cur = cur.replace(minute=0) + dt.timedelta(hours=1)
        elif cur.minute not in cron.minutes:
            cur += dt.timedelta(minutes=1)
        else:
            for u in _instants(cur, zone, every_hour):
                if u > t and (best is None or u < best):
                    best, best_naive = u, u.astimezone(zone).replace(tzinfo=None)
            cur += dt.timedelta(minutes=1)
    if best is not None:
        return best
    raise CronError(f"The cron rule `{cron.text}` never comes due.")


def latest_due(cron: Cron, tz: str, first: dt.datetime, now: dt.datetime) -> dt.datetime:
    """The last due time that is not after `now`, starting from `first` (which is itself due). Used after a stop: only that one is run."""
    cur = first
    for _ in range(100_000):
        nxt = next_after(cron, tz, cur)
        if nxt > now:
            return cur
        cur = nxt
    return cur


def due_between(text: str, tz: str, start: dt.datetime, end: dt.datetime) -> list[dt.datetime]:
    """Every due time after `start` up to and including `end` (UTC). For a test that drives a fake clock."""
    cron, out, cur = parse(text), [], start
    while len(out) < 10_000:
        cur = next_after(cron, tz, cur)
        if cur > end:
            return out
        out.append(cur)
    return out


def min_step_minutes(cron: Cron) -> int:
    """The shortest time between two due times, in minutes, over about 600 due times from a fixed day (time zone UTC)."""
    cur = dt.datetime(2026, 1, 1, tzinfo=UTC)
    gaps, prev = [], None
    for _ in range(600):
        cur = next_after(cron, "UTC", cur)
        if prev is not None:
            gaps.append(int((cur - prev).total_seconds() // 60))
        prev = cur
        if prev.year > 2040:
            break
    return min(gaps) if gaps else 24 * 60 * 366


def runs_in_four_weeks(cron: Cron) -> int:
    """How many times the rule is due in 28 days from a fixed Monday. The measure of "more often" for an update."""
    start = dt.datetime(2026, 1, 5, tzinfo=UTC)
    return len(due_between(cron.text, "UTC", start - dt.timedelta(minutes=1), start + dt.timedelta(days=28)))


def more_often(old_text: str, new_text: str) -> bool:
    """Does the new rule run more often than the old one (more times in four weeks, or a shorter step)? A rule that cannot be read counts as more often."""
    try:
        a, b = parse(old_text), parse(new_text)
    except CronError:
        return True
    return runs_in_four_weeks(b) > runs_in_four_weeks(a) or min_step_minutes(b) < min_step_minutes(a)


def zone_ok(tz: str) -> bool:
    try:
        ZoneInfo(tz)
        return True
    except Exception:  # noqa: BLE001 - an unknown or bad name
        return False


def _nth(values) -> str:
    names = [str(x) for x in values]  # the caller gives them in the order to read
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def describe(text: str) -> str:
    """The rule in words, for the owner: "every Friday at 18:00". A rule that has no short words reads "by the rule `...`"."""
    try:
        c = parse(text)
    except CronError:
        return f"by the rule `{str(text)[:MAX_CRON_CHARS]}`"
    one = len(c.minutes) == 1 and len(c.hours) == 1
    at = f"{min(c.hours):02d}:{min(c.minutes):02d}" if one else ""
    all_months = len(c.months) == 12
    if len(c.hours) == 24 and len(c.minutes) < 60 and c.star_dom and c.star_dow and all_months:
        mins = sorted(c.minutes)
        if len(mins) == 60:
            return "every minute"
        if len(mins) > 1 and len({b - a for a, b in zip(mins, mins[1:])}) == 1 and mins[0] == 0 and 60 % (mins[1] - mins[0]) == 0:
            return f"every {mins[1] - mins[0]} minutes"
        if len(mins) == 1:
            return "every hour" if mins[0] == 0 else f"every hour at minute {mins[0]}"
    if one and all_months:
        if c.star_dom and c.star_dow:
            return f"every day at {at}"
        if c.star_dom:
            wd = sorted(c.weekdays)
            if wd == [1, 2, 3, 4, 5]:
                return f"every weekday at {at}"
            if wd == [0, 6]:
                return f"every Saturday and Sunday at {at}"
            return "every " + _nth([DAYS[d] for d in wd]) + f" at {at}"
        if c.star_dow:
            days = sorted(c.days)
            return f"on day {_nth(days)} of every month at {at}" if len(days) == 1 else f"on days {_nth(days)} of every month at {at}"
    return f"by the rule `{c.text}`"


@dataclass(frozen=True)
class More:
    """A schedule handler returns `More(after=5)` to be called again in `after` seconds, with its saved state (`ctx.state`). For a long import: do one part, save where you are,
    return `More`. It is not a failure. The server stops a run after 200 calls, or after 6 hours from its first call, and shows that in Activity."""

    after: int = 5

    def __post_init__(self) -> None:
        if isinstance(self.after, bool) or not isinstance(self.after, int) or not 1 <= self.after <= MAX_AFTER_SECONDS:
            raise ValueError(f"More(after=...) must be a whole number of seconds from 1 to {MAX_AFTER_SECONDS}.")

    def to_dict(self) -> dict:
        return {"after": self.after}


@dataclass(frozen=True)
class Run:
    """What a schedule handler gets besides `ctx`. `name` is the schedule, `scheduled_for` the time it was due (aware, UTC), `catch_up` is true when the server was not running at that
    time and runs it late (a time that was missed is run once, not once for each time), `manual` is true when the owner pressed Run now, and `call` counts the calls of this run: 1,
    then 2 after a `More`, and so on."""

    name: str
    scheduled_for: dt.datetime
    catch_up: bool = False
    manual: bool = False
    call: int = 1

    @property
    def first(self) -> bool:
        return self.call == 1

    @classmethod
    def from_dict(cls, d: dict) -> "Run":
        raw = d.get("scheduled_for") or ""
        when = dt.datetime.fromisoformat(raw.replace("Z", "+00:00")) if raw else dt.datetime.now(UTC)
        return cls(str(d.get("name", "")), when if when.tzinfo else when.replace(tzinfo=UTC), bool(d.get("catch_up")), bool(d.get("manual")), int(d.get("call", 1) or 1))

    def to_dict(self) -> dict:
        return {"name": self.name, "scheduled_for": self.scheduled_for.astimezone(UTC).isoformat(), "catch_up": self.catch_up, "manual": self.manual, "call": self.call}


def problems(manifest: dict) -> list[tuple[str, str, str, str]]:
    """The problems of `schedules` in a manifest, as (code, path, message, fix). The codes: `schedule_count`, `schedule_cron`, `schedule_step`, `schedule_title`."""
    sch = manifest.get("schedules")
    if sch is None:
        return []
    if not isinstance(sch, dict):
        return []  # the schema says what is wrong
    out: list[tuple[str, str, str, str]] = []
    if len(sch) > MAX_SCHEDULES:
        out.append(("schedule_count", "/schedules", f"The extension has {len(sch)} schedules. The most is {MAX_SCHEDULES}.", f"Remove {len(sch) - MAX_SCHEDULES} schedule(s), or do the work in one schedule."))
    for name, spec in sorted(sch.items()):
        if not isinstance(spec, dict):
            continue
        path = f"/schedules/{name}"
        if isinstance(spec.get("title"), str) and (not spec["title"].strip() or len(spec["title"]) > MAX_TITLE_CHARS):
            out.append(("schedule_title", f"{path}/title", f"The title of the schedule {name} must have 1 to {MAX_TITLE_CHARS} characters.", "Write a short title the owner will understand."))
        if "cron" not in spec:
            continue
        try:
            cron = parse(spec["cron"])
        except CronError as e:
            out.append(("schedule_cron", f"{path}/cron", f"The schedule {name}: {e}", "Use five fields, for example `0 18 * * 5` for every Friday at 18:00."))
            continue
        step = min_step_minutes(cron)
        if step < MIN_STEP_MINUTES:
            out.append(("schedule_step", f"{path}/cron", f"The schedule {name} runs every {step} minute(s). The shortest time between two runs is {MIN_STEP_MINUTES} minutes.",
                        "Use a step of 15 minutes or more, for example `*/15 * * * *`. For faster work, handle an event."))
    return out
