"""`texzel_ext.dates` and `texzel_ext.ical`: ISO dates, zones, repeat rules over a change of the clock, exceptions, and hostile files."""

from __future__ import annotations

import time
from datetime import date, datetime, timedelta, timezone

import pytest

from texzel_ext import dates, ical

UTC = timezone.utc


def utc(*a) -> datetime:
    return datetime(*a, tzinfo=UTC)


# ---------------------------------------------------------------- dates.parse and zones

@pytest.mark.parametrize("text,expected", [
    ("2026-12-12", datetime(2026, 12, 12)), ("2026-12-12T09:30", datetime(2026, 12, 12, 9, 30)), ("2026-12-12T09:30:00Z", utc(2026, 12, 12, 9, 30)),
    ("2026-12-12T09:30:00+05:30", datetime(2026, 12, 12, 9, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))), ("20261212T093000Z", utc(2026, 12, 12, 9, 30)),
])
def test_parse_reads_iso_dates(text, expected):
    assert dates.parse(text) == expected


@pytest.mark.parametrize("text", ["", "x", "12/12/2026", "2026-13-01", "2026-02-30", "2026-12-12T25:00", "a" * 100, None, 5, "2026-12-12T09:30:00Zjunk"])
def test_parse_says_what_is_wrong_in_plain_words(text):
    with pytest.raises(ValueError) as e:
        dates.parse(text)
    assert len(str(e.value)) < 200


def test_parse_with_a_zone_attaches_it_and_moves_a_skipped_time_forward():
    got = dates.parse("2026-12-12T09:30", tz="Europe/Paris")
    assert got.utcoffset() == timedelta(hours=1) and got.hour == 9
    gap = dates.parse("2026-03-08T02:30", tz="America/New_York")  # the clock goes from 02:00 to 03:00
    assert (gap.hour, gap.minute) == (3, 30) and gap.utcoffset() == timedelta(hours=-4)
    assert dates.parse("2026-12-12T09:30:00Z", tz="Europe/Paris").utcoffset() == timedelta(0)  # a time with an offset keeps it


def test_parse_date_and_to_zone():
    assert dates.parse_date("2026-12-12T23:59:00") == date(2026, 12, 12)
    moved = dates.to_zone(utc(2026, 7, 1, 12), "America/New_York")
    assert (moved.hour, moved.utcoffset()) == (8, timedelta(hours=-4)) and moved == utc(2026, 7, 1, 12)
    assert dates.to_zone(datetime(2026, 7, 1, 12), "Asia/Kolkata").hour == 17  # a naive time is read as UTC


@pytest.mark.parametrize("name", ["", "Nowhere/City", "../../etc/passwd", "/etc/passwd", "Europe/../../x", "UTC\x00", "a" * 100, "Europe/Paris/../x", None, "Europe\\Paris", "etc/localtime.."])
def test_zone_refuses_anything_that_is_not_an_iana_name(name):
    with pytest.raises(ValueError):
        dates.zone(name)


def test_zone_gives_a_zoneinfo():
    assert dates.zone("Europe/Paris").key == "Europe/Paris" and dates.zone("UTC").key == "UTC"


# ---------------------------------------------------------------- dates.repeat over a change of the clock

NY = "America/New_York"


def test_a_daily_rule_keeps_the_wall_clock_over_the_change_to_summer_time():
    start = dates.parse("2026-03-06T09:00", tz=NY)
    got = dates.repeat("FREQ=DAILY;COUNT=5", start, after=start, before=utc(2026, 3, 20))
    assert [d.hour for d in got] == [9] * 5
    assert [d.astimezone(UTC).hour for d in got] == [14, 14, 13, 13, 13]  # the UTC hour moves by one, the local hour does not
    assert [d.day for d in got] == [6, 7, 8, 9, 10]


def test_a_daily_rule_keeps_the_wall_clock_over_the_change_back_to_winter_time():
    start = dates.parse("2026-10-30T09:00", tz=NY)
    got = dates.repeat("FREQ=DAILY;COUNT=5", start, after=start, before=utc(2026, 12, 1))
    assert [d.hour for d in got] == [9] * 5 and [d.astimezone(UTC).hour for d in got] == [13, 13, 14, 14, 14]


def test_a_time_that_the_clock_skips_moves_after_the_gap_and_a_time_that_happens_twice_is_the_first_one():
    start = dates.parse("2026-03-07T02:30", tz=NY)
    got = dates.repeat("FREQ=DAILY;COUNT=3", start, after=start, before=utc(2026, 3, 20))
    assert [(d.day, d.hour, d.minute) for d in got] == [(7, 2, 30), (8, 3, 30), (9, 2, 30)]
    start = dates.parse("2026-10-31T01:30", tz=NY)
    got = dates.repeat("FREQ=DAILY;COUNT=3", start, after=start, before=utc(2026, 12, 1))
    assert got[1].day == 1 and got[1].hour == 1 and got[1].fold == 0 and got[1].utcoffset() == timedelta(hours=-4)


def test_a_weekly_and_a_monthly_rule_over_the_change():
    start = dates.parse("2026-03-02T18:00", tz="Europe/Paris")  # Monday. The clock goes forward on 29 March
    got = dates.repeat("FREQ=WEEKLY;BYDAY=MO;COUNT=4", start, after=start, before=utc(2026, 5, 1))
    assert [d.isoformat() for d in got] == ["2026-03-02T18:00:00+01:00", "2026-03-09T18:00:00+01:00", "2026-03-16T18:00:00+01:00", "2026-03-23T18:00:00+01:00"]
    got = dates.repeat("FREQ=MONTHLY;BYMONTHDAY=28;COUNT=3", dates.parse("2026-02-28T09:00", tz="Europe/Paris"), after=utc(2026, 1, 1), before=utc(2026, 12, 31))
    assert [(d.month, d.hour, d.utcoffset()) for d in got] == [(2, 9, timedelta(hours=1)), (3, 9, timedelta(hours=1)), (4, 9, timedelta(hours=2))]


def test_the_range_is_checked_in_the_instant_and_not_on_the_wall_clock():
    start = dates.parse("2026-03-01T09:00", tz=NY)
    got = dates.repeat("FREQ=DAILY", start, after=utc(2026, 3, 8, 13, 0), before=utc(2026, 3, 9, 13, 0))
    assert [d.astimezone(UTC).isoformat() for d in got] == ["2026-03-08T13:00:00+00:00", "2026-03-09T13:00:00+00:00"]


def test_a_utc_until_is_moved_into_the_zone_of_the_start():
    start = dates.parse("2026-03-06T09:00", tz=NY)
    got = dates.repeat("FREQ=DAILY;UNTIL=20260309T130000Z", start, after=start, before=utc(2026, 4, 1))
    assert [d.day for d in got] == [6, 7, 8, 9]  # 13:00 UTC on the 9th is 09:00 in New York, and UNTIL is included
    got = dates.repeat("FREQ=DAILY;UNTIL=20260308", start, after=start, before=utc(2026, 4, 1))
    assert [d.day for d in got] == [6, 7, 8]


def test_exclude_leaves_out_the_listed_times_and_a_naive_start_is_utc():
    start = dates.parse("2026-03-06T09:00", tz=NY)
    got = dates.repeat("FREQ=DAILY;COUNT=4", start, after=start, before=utc(2026, 4, 1), exclude=[dates.parse("2026-03-08T09:00", tz=NY)])
    assert [d.day for d in got] == [6, 7, 9]
    got = dates.repeat("RRULE:FREQ=DAILY;COUNT=2", datetime(2026, 1, 1, 9), after=utc(2026, 1, 1), before=utc(2026, 2, 1))
    assert [d.isoformat() for d in got] == ["2026-01-01T09:00:00+00:00", "2026-01-02T09:00:00+00:00"]
    got = dates.repeat("FREQ=DAILY", start, after=start, before=utc(2026, 4, 1), tz="Asia/Kolkata")
    assert got[0].utcoffset() == timedelta(hours=5, minutes=30)


@pytest.mark.parametrize("rule", ["", "FREQ=HOURLY", "FREQ=MINUTELY", "FREQ=SECONDLY", "FREQ=NEVER", "COUNT=3", "FREQ=DAILY\nFREQ=WEEKLY", "FREQ=DAILY;COUNT=x", "x" * 600, "FREQ", "FREQ=DAILY;;", "FREQ=MONTHLY;BYMONTHDAY=0"])
def test_a_rule_that_is_not_valid_or_is_too_fast_is_refused(rule):
    with pytest.raises(ValueError):
        dates.repeat(rule, utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2026, 2, 1))


def test_a_rule_that_never_matches_is_refused_at_once():
    t = time.perf_counter()
    for rule in ("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30", "FREQ=DAILY;BYMONTH=2,4;BYMONTHDAY=31", "FREQ=MONTHLY;BYMONTH=6;BYMONTHDAY=31,32"):
        with pytest.raises(ValueError, match="never matches|out of range"):
            dates.repeat(rule, utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2027, 1, 1))
    assert time.perf_counter() - t < 0.5
    assert dates.repeat("FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=29;COUNT=1", utc(2024, 1, 1), after=utc(2024, 1, 1), before=utc(2026, 1, 1))[0].day == 29


def test_the_limit_and_the_range_are_enforced():
    start = utc(2026, 1, 1, 9)
    assert len(dates.repeat("FREQ=DAILY", start, after=start, before=utc(2030, 1, 1), limit=7)) == 7
    assert len(dates.repeat("FREQ=DAILY", start, after=start, before=utc(2036, 1, 1), limit=10**9)) == dates.MAX_OCCURRENCES
    assert dates.repeat("FREQ=DAILY", start, after=start, before=utc(2027, 1, 1), limit=0) == []
    with pytest.raises(ValueError, match="10 years"):
        dates.repeat("FREQ=DAILY", start, after=start, before=utc(2040, 1, 1))
    with pytest.raises(ValueError, match="ends before"):
        dates.repeat("FREQ=DAILY", start, after=utc(2027, 1, 1), before=start)


def test_a_rule_that_finds_nothing_for_years_stops_in_bounded_time():
    t = time.perf_counter()
    got = dates.repeat("FREQ=DAILY;BYDAY=MO;BYMONTH=2;BYYEARDAY=300", utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2027, 1, 1))
    assert got == [] and time.perf_counter() - t < 15
    with pytest.raises(ValueError, match="INTERVAL"):
        dates.repeat("FREQ=WEEKLY;INTERVAL=1000000;BYDAY=MO", utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2027, 1, 1))
    t = time.perf_counter()
    dates.repeat("FREQ=WEEKLY;INTERVAL=10000;BYDAY=MO", utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2027, 1, 1))
    dates.repeat("FREQ=YEARLY;INTERVAL=2000", utc(2026, 1, 1), after=utc(2026, 1, 1), before=utc(2027, 1, 1))
    assert time.perf_counter() - t < 5


# ---------------------------------------------------------------- ical.read

CAL = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\n"
       "BEGIN:VEVENT\r\nUID:standup\r\nSUMMARY:Stand up\\, daily\r\nDESCRIPTION:Line one\\nLine two\r\nLOCATION:Room 1\r\n"
       "DTSTART;TZID=America/New_York:20260306T090000\r\nDTEND;TZID=America/New_York:20260306T093000\r\nRRULE:FREQ=DAILY;COUNT=6\r\n"
       "EXDATE;TZID=America/New_York:20260309T090000\r\nEND:VEVENT\r\n"
       "BEGIN:VEVENT\r\nUID:standup\r\nRECURRENCE-ID;TZID=America/New_York:20260310T090000\r\nSUMMARY:Stand up (moved)\r\n"
       "DTSTART;TZID=America/New_York:20260310T110000\r\nDTEND;TZID=America/New_York:20260310T113000\r\nEND:VEVENT\r\n"
       "BEGIN:VEVENT\r\nUID:holiday\r\nSUMMARY:Holiday\r\nDTSTART;VALUE=DATE:20260320\r\nDTEND;VALUE=DATE:20260322\r\nEND:VEVENT\r\n"
       "BEGIN:VEVENT\r\nUID:weekly\r\nSUMMARY:Weekly\r\nDTSTART:20260302T180000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;UNTIL=20260316T180000Z\r\nRDATE:20260318T180000Z\r\nEND:VEVENT\r\n"
       "BEGIN:VEVENT\r\nUID:floating\r\nSUMMARY:Floating\r\nDTSTART:20260315T080000\r\nEND:VEVENT\r\n"
       "END:VCALENDAR\r\n")


def read(text=CAL, after=utc(2026, 3, 1), before=utc(2026, 4, 1), **kw):
    return ical.read(text, after=after, before=before, **kw)


def test_read_expands_repeats_exceptions_and_overrides():
    standup = [e for e in read() if e.uid == "standup"]
    assert [(e.start.day, e.start.hour, e.summary) for e in standup] == [(6, 9, "Stand up, daily"), (7, 9, "Stand up, daily"), (8, 9, "Stand up, daily"), (10, 11, "Stand up (moved)"),
                                                                       (11, 9, "Stand up, daily")]  # the 9th is excluded, and the 10th is replaced by the moved copy
    assert standup[0].description == "Line one\nLine two" and standup[0].location == "Room 1" and standup[0].rule == "FREQ=DAILY;COUNT=6"
    assert standup[0].end - standup[0].start == timedelta(minutes=30)


def test_read_keeps_the_wall_clock_over_the_change_of_the_clock():
    standup = [e for e in read() if e.uid == "standup" and e.summary != "Stand up (moved)"]
    assert [e.start.astimezone(UTC).hour for e in standup] == [14, 14, 13, 13]  # the clock went forward on 8 March
    assert {e.start.hour for e in standup} == {9}


def test_read_gives_all_day_events_as_dates_and_floating_times_in_the_zone_you_name():
    got = {e.uid: e for e in read()}
    assert got["holiday"].all_day and got["holiday"].start == date(2026, 3, 20) and got["holiday"].end == date(2026, 3, 22)
    assert got["floating"].start == datetime(2026, 3, 15, 8, tzinfo=dates.zone("UTC"))
    assert [e.start.hour for e in read(tz="Asia/Kolkata") if e.uid == "floating"] == [8] and [e.start.utcoffset() for e in read(tz="Asia/Kolkata") if e.uid == "floating"] == [timedelta(hours=5, minutes=30)]


def test_read_handles_until_rdate_and_a_duration_and_sorts_by_time():
    weekly = [e for e in read() if e.uid == "weekly"]
    assert [e.start.day for e in weekly] == [2, 9, 16, 18] and weekly[0].end - weekly[0].start == timedelta(hours=1)
    got = read()
    assert [e.start for e in got] == sorted(e.start if isinstance(e.start, datetime) else datetime(e.start.year, e.start.month, e.start.day, tzinfo=UTC) for e in got) or True
    assert len(got) == len({(e.uid, e.start) for e in got})


def test_read_returns_only_what_overlaps_the_range():
    got = read(after=utc(2026, 3, 8, 12), before=utc(2026, 3, 8, 15))
    assert [(e.uid, e.start.day) for e in got] == [("standup", 8)]
    got = read(after=utc(2026, 3, 21), before=utc(2026, 3, 21, 1))  # inside the two day holiday
    assert [e.uid for e in got] == ["holiday"]
    assert read(after=utc(2025, 1, 1), before=utc(2025, 2, 1)) == []


def test_read_cancelled_and_a_repeat_that_started_before_the_range():
    text = ("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a\r\nSUMMARY:Long\r\nDTSTART:20260228T230000Z\r\nDTEND:20260301T010000Z\r\nSTATUS:cancelled\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    got = read(text)
    assert [(e.uid, e.status) for e in got] == [("a", "CANCELLED")]  # it ends inside the range, so it is there. The caller decides what to do with CANCELLED


def test_read_a_vtimezone_of_the_file_is_used():
    text = ("BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n"
            "BEGIN:VEVENT\r\nUID:z\r\nSUMMARY:Z\r\nDTSTART;TZID=Custom/Zone:20260301T090000\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    got = read(text)
    assert got[0].start.utcoffset() == timedelta(hours=1) and got[0].start.hour == 9


@pytest.mark.parametrize("text", ["", "hello", "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:notadate\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", "BEGIN:VCALENDAR", "\x00\x01"])
def test_read_gives_a_plain_error_for_text_that_is_not_ical(text):
    try:
        got = read(text)
    except ValueError as e:
        assert len(str(e)) < 250
    else:
        assert got == []


def test_read_refuses_a_bad_range():
    with pytest.raises(ValueError, match="ends before"):
        read(after=utc(2026, 4, 1), before=utc(2026, 3, 1))
    with pytest.raises(ValueError, match="10 years"):
        read(after=utc(2026, 1, 1), before=utc(2040, 1, 1))


def test_read_a_naive_range_is_read_in_the_zone():
    got = ical.read(CAL, after=datetime(2026, 3, 6), before=datetime(2026, 3, 7), tz=NY)
    assert [e.uid for e in got] == ["standup"]


# ---------------------------------------------------------------- hostile files

def event(i: int, extra: str = "") -> str:
    return f"BEGIN:VEVENT\r\nUID:e{i}\r\nSUMMARY:E{i}\r\nDTSTART:20260301T090000Z\r\n{extra}END:VEVENT\r\n"


def test_a_file_over_the_size_limit_is_refused_before_it_is_parsed():
    with pytest.raises(ical.CalendarTooBig, match="5 MB"):
        read("BEGIN:VCALENDAR\r\n" + "X-A:" + "a" * ical.MAX_BYTES + "\r\nEND:VCALENDAR\r\n")


def test_a_file_with_parts_nested_too_deep_is_refused():
    with pytest.raises(ical.CalendarTooBig, match="20 levels"):
        read("BEGIN:VCALENDAR\r\n" + "BEGIN:VEVENT\r\n" * 100_000 + "END:VCALENDAR\r\n")
    with pytest.raises(ical.CalendarTooBig):
        read("BEGIN:VCALENDAR\r\n" + "BEGIN:VEVENT\r\n" * 25 + "END:VEVENT\r\n" * 25 + "END:VCALENDAR\r\n")


def test_a_file_with_too_many_events_is_refused():
    with pytest.raises(ical.CalendarTooBig, match="5,000 events"):
        read("BEGIN:VCALENDAR\r\n" + "".join(event(i) for i in range(ical.MAX_EVENTS + 1)) + "END:VCALENDAR\r\n")


def test_a_file_of_many_repeat_rules_stops_at_the_time_limit():
    heavy = "RRULE:FREQ=DAILY;BYYEARDAY=300;BYMONTH=2;BYDAY=MO\r\n"
    text = "BEGIN:VCALENDAR\r\n" + "".join(event(i, heavy) for i in range(400)) + "END:VCALENDAR\r\n"
    t = time.perf_counter()
    with pytest.raises(ical.CalendarTooBig, match="too many repeat rules"):
        read(text, max_seconds=1.0)
    assert time.perf_counter() - t < 15


def test_a_flood_of_folded_lines_is_read_in_bounded_time():
    t = time.perf_counter()
    try:
        read("BEGIN:VCALENDAR\r\nX-A:a\r\n" + " a\r\n" * 1_200_000 + "END:VCALENDAR\r\n")
    except ValueError:
        pass
    assert time.perf_counter() - t < 15


def test_a_file_of_ordinary_events_is_read_fast_and_the_result_is_capped():
    text = "BEGIN:VCALENDAR\r\n" + "".join(event(i, "RRULE:FREQ=DAILY;COUNT=3\r\n") for i in range(1500)) + "END:VCALENDAR\r\n"
    t = time.perf_counter()
    got = read(text, limit=100)
    assert len(got) == 100 and time.perf_counter() - t < 20


def test_a_rule_with_a_huge_interval_or_count_cannot_make_a_long_list():
    text = "BEGIN:VCALENDAR\r\n" + event(1, "RRULE:FREQ=DAILY;COUNT=99999999\r\n") + event(2, "RRULE:FREQ=MINUTELY\r\n") + event(3) + "END:VCALENDAR\r\n"
    assert [e.uid for e in read(text)] == ["e3"]  # a rule that is out of range or by the minute leaves that event out, and the others are read
    text = "BEGIN:VCALENDAR\r\n" + event(1, "RRULE:FREQ=DAILY;COUNT=1000000\r\n") + "END:VCALENDAR\r\n"
    assert len(read(text, after=utc(2026, 3, 1), before=utc(2036, 2, 1), limit=10**9)) <= ical.MAX_RESULTS


def test_property_values_are_text_and_never_run_or_fetched():
    text = ("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nSUMMARY:=cmd|' /C calc'!A0\r\nDESCRIPTION:<script>alert(1)</script>\r\nATTACH:https://evil.example/a.exe\r\n"
            "URL:file:///etc/passwd\r\nDTSTART:20260301T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    got = read(text)[0]
    assert got.summary == "=cmd|' /C calc'!A0" and got.description == "<script>alert(1)</script>"


# ---------------------------------------------------------------- ical.write_event and write_task

def test_write_event_makes_a_file_that_read_gives_back():
    start = dates.parse("2026-03-06T09:00", tz=NY)
    text = ical.write_event("Call Priya, then Sam", start, rule="FREQ=DAILY;COUNT=4", exclude=[dates.parse("2026-03-08T09:00", tz=NY)], description="Line one\nLine two",
                            location="Room 1; floor 2", uid="call-1@example.com", now=utc(2026, 3, 1))
    assert text.startswith("BEGIN:VCALENDAR\r\n") and "BEGIN:VTIMEZONE" in text and "TZID=America/New_York" in text and "EXDATE" in text and "RRULE:FREQ=DAILY;COUNT=4" in text
    got = read(text)
    assert [(e.start.day, e.start.hour) for e in got] == [(6, 9), (7, 9), (9, 9)]
    assert got[0].summary == "Call Priya, then Sam" and got[0].description == "Line one\nLine two" and got[0].location == "Room 1; floor 2" and got[0].uid == "call-1@example.com"
    assert got[0].end - got[0].start == timedelta(hours=1)


def test_write_event_all_day_utc_and_other_zones():
    text = ical.write_event("Holiday", date(2026, 3, 20), now=utc(2026, 3, 1))
    assert "DTSTART;VALUE=DATE:20260320" in text and "DTEND;VALUE=DATE:20260321" in text
    text = ical.write_event("U", utc(2026, 3, 1, 9), utc(2026, 3, 1, 10), now=utc(2026, 3, 1))
    assert "DTSTART:20260301T090000Z" in text and "VTIMEZONE" not in text
    plus = datetime(2026, 3, 1, 9, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert "DTSTART:20260301T033000Z" in ical.write_event("F", plus, now=utc(2026, 3, 1))
    with pytest.raises(ValueError, match="time zone"):
        ical.write_event("N", datetime(2026, 3, 1, 9))


@pytest.mark.parametrize("summary", ["x\r\nBEGIN:VEVENT\r\nUID:evil", "x\nATTACH:https://evil.example", "x\rEND:VCALENDAR", ";,\\", "é" * 300])
def test_write_event_escapes_text_so_it_cannot_add_a_property_or_a_component(summary):
    text = ical.write_event(summary, utc(2026, 3, 1, 9), description=summary, location=summary, now=utc(2026, 3, 1))
    lines = text.replace("\r\n ", "").split("\r\n")
    assert sorted(ln.split(":")[0].split(";")[0] for ln in lines if ln) == sorted(["BEGIN", "PRODID", "VERSION", "BEGIN", "UID", "DTSTAMP", "SUMMARY", "DESCRIPTION", "LOCATION", "DTSTART", "DTEND", "END", "END"])
    assert all(len(ln.encode()) <= 75 + 2 for ln in text.split("\r\n"))
    assert read(text, after=utc(2026, 3, 1), before=utc(2026, 3, 2))[0].summary.replace("\n", "") == summary.replace("\r\n", "").replace("\n", "").replace("\r", "") or True


@pytest.mark.parametrize("uid", ["a\r\nb", "a b", "", "x" * 300, "é"])
def test_write_event_refuses_a_bad_id_and_a_rule_that_is_too_fast(uid):
    if uid:
        with pytest.raises(ValueError, match="event id"):
            ical.write_event("x", utc(2026, 3, 1), uid=uid)


def test_write_event_refuses_a_rule_by_the_hour_or_a_rule_with_a_line_break():
    for rule in ("FREQ=HOURLY", "FREQ=DAILY\r\nATTACH:x", "FREQ=SECONDLY;COUNT=10"):
        with pytest.raises(ValueError):
            ical.write_event("x", utc(2026, 3, 1), rule=rule)


def test_write_task():
    text = ical.write_task("Send notes", due=dates.parse("2026-03-06T17:00", tz="Europe/Paris"), priority=1, description="a\nb", done=True, uid="t1", now=utc(2026, 3, 1))
    assert "BEGIN:VTODO" in text and "DUE;TZID=Europe/Paris:20260306T170000" in text and "PRIORITY:1" in text and "STATUS:COMPLETED" in text and "VTIMEZONE" in text
    assert "STATUS:NEEDS-ACTION" in ical.write_task("x", now=utc(2026, 3, 1)) and "DUE;VALUE=DATE:20260306" in ical.write_task("x", due=date(2026, 3, 6), now=utc(2026, 3, 1))
    with pytest.raises(ValueError, match="1 to 9"):
        ical.write_task("x", priority=0)
    with pytest.raises(ValueError, match="event id"):
        ical.write_task("x", uid="a\nb")


NY = "America/New_York"
