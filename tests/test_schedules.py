"""Schedules in the SDK: the cron text, the next time over a change of the clock, the manifest checks, the scanner, `More`, the harness and the protocol. No real waiting."""

from datetime import datetime, timedelta, timezone

import pytest

from texzel_ext import More, manifest as mf, risk, scan as scanlib
from texzel_ext import schedules as sc
from texzel_ext.ext import Extension
from texzel_ext.protocol import dispatch, make_ctx_factory
from texzel_ext.testing import Harness

UTC = timezone.utc


def at(text):
    return datetime.fromisoformat(text).astimezone(UTC)


def man(**schedules):
    return {"schema": 1, "id": "io.github.alice.tinytodo", "name": "Tiny Todo", "version": "1.0.0", "summary": "Sends tasks.", "kind": "code", "texzel": ">=0.2",
            "author": {"name": "Alice"}, "entry": "main:ext", "permissions": {"data": []}, "schedules": schedules}


def sched(cron="0 18 * * 5", title="Weekly digest"):
    return {"cron": cron, "title": title}


def codes(manifest):
    return sorted((p.code, p.path) for p in mf.validate(manifest) if p.level == "error")


# ---------------------------------------------------------------- the cron text
def test_a_normal_rule_reads_and_gives_the_next_friday():
    c = sc.parse("0 18 * * 5")
    assert sc.next_after(c, "UTC", at("2026-12-12T10:00:00+00:00")) == at("2026-12-18T18:00:00+00:00")
    assert sc.next_after(c, "UTC", at("2026-12-18T18:00:00+00:00")) == at("2026-12-25T18:00:00+00:00")  # after, never the same time


@pytest.mark.parametrize("text, word", [
    ("", "empty"), ("* * * *", "4 fields"), ("* * * * * *", "6 fields"), ("60 * * * *", "out of range"), ("* 24 * * *", "out of range"), ("* * 0 * *", "out of range"),
    ("* * * 13 *", "out of range"), ("* * * * 8", "out of range"), ("5-2 * * * *", "backwards"), ("*/0 * * * *", "1 or more"), ("MON * * * *", "only digits"),
    ("@daily", "only digits"), ("0 0 31 2 *", "never comes due"), ("1,,2 * * * *", "not valid"), ("a" * 500, "characters"), ("0 0 * * *\n0 0 * * *", "only digits"),
    ("0 0 * * * ; rm -rf /", "only digits"), ("０ 0 * * *", "only digits"), ("1-2-3 * * * *", "not valid"), ("*/ * * * *", "not valid"),
])
def test_a_hostile_or_wrong_rule_is_refused_with_a_plain_message(text, word):
    with pytest.raises(sc.CronError) as e:
        sc.parse(text)
    assert word in str(e.value)


def test_a_rule_that_is_not_text_is_refused():
    for bad in (None, 5, ["0 0 * * *"], {"a": 1}):
        with pytest.raises(sc.CronError):
            sc.parse(bad)


def test_a_huge_list_does_not_make_a_slow_parse():
    sc.parse(",".join(str(i % 60) for i in range(30)) + " * * * *")
    with pytest.raises(sc.CronError):
        sc.parse("," * 99)


def test_day_of_month_or_day_of_week_when_both_are_given():
    c = sc.parse("0 9 13 * 5")  # the 13th, or a Friday
    days = [d.day for d in sc.due_between(c.text, "UTC", at("2026-11-01T00:00:00+00:00"), at("2026-11-30T23:00:00+00:00"))]
    assert days == [6, 13, 20, 27]


def test_sunday_is_0_and_7():
    a = sc.due_between("0 0 * * 0", "UTC", at("2026-12-01T00:00:00+00:00"), at("2026-12-31T00:00:00+00:00"))
    b = sc.due_between("0 0 * * 7", "UTC", at("2026-12-01T00:00:00+00:00"), at("2026-12-31T00:00:00+00:00"))
    assert a == b and [d.day for d in a] == [6, 13, 20, 27]


def test_the_shortest_step_and_the_words():
    assert sc.min_step_minutes(sc.parse("*/15 * * * *")) == 15
    assert sc.min_step_minutes(sc.parse("0,10 * * * *")) == 10
    assert sc.min_step_minutes(sc.parse("0,59 23,0 * * *")) == 1  # across midnight
    assert sc.min_step_minutes(sc.parse("0 18 * * 5")) == 7 * 24 * 60
    assert sc.describe("0 18 * * 5") == "every Friday at 18:00"
    assert sc.describe("30 8 * * 1-5") == "every weekday at 08:30"
    assert sc.describe("0 6 * * *") == "every day at 06:00"
    assert sc.describe("0 6 1,15 * *") == "on days 1 and 15 of every month at 06:00"
    assert sc.describe("*/15 * * * *") == "every 15 minutes"
    assert sc.describe("0 9 * * 1,3,5") == "every Monday, Wednesday and Friday at 09:00"
    assert sc.describe("5 4 2 3 *") == "by the rule `5 4 2 3 *`"
    assert sc.describe("not a rule").startswith("by the rule")


# ---------------------------------------------------------------- the clock changes
BERLIN = "Europe/Berlin"


def test_a_fixed_time_in_the_hour_that_the_clock_skips_runs_once_after_the_jump():
    # 29 March 2026: 02:00 became 03:00 in Berlin. 02:30 does not exist.
    got = sc.due_between("30 2 * * *", BERLIN, at("2026-03-28T00:00:00+00:00"), at("2026-03-31T00:00:00+00:00"))
    assert [d.astimezone(sc.ZoneInfo(BERLIN)).strftime("%d %H:%M") for d in got] == ["28 02:30", "29 03:30", "30 02:30"]  # one run each day, none lost, none doubled


def test_a_fixed_time_in_the_hour_that_the_clock_shows_twice_runs_once():
    # 25 October 2026: 03:00 became 02:00 in Berlin. 02:30 exists twice.
    got = sc.due_between("30 2 * * *", BERLIN, at("2026-10-24T00:00:00+00:00"), at("2026-10-27T00:00:00+00:00"))
    assert len(got) == 3 and len({d.date() for d in got}) == 3
    assert [d.astimezone(sc.ZoneInfo(BERLIN)).strftime("%d %H:%M") for d in got] == ["24 02:30", "25 02:30", "26 02:30"]


def test_a_rule_for_every_half_hour_keeps_its_pace_over_both_changes():
    spring = sc.due_between("*/30 * * * *", BERLIN, at("2026-03-28T23:00:00+00:00"), at("2026-03-29T03:00:00+00:00"))
    gaps = {int((b - a).total_seconds() // 60) for a, b in zip(spring, spring[1:])}
    assert gaps == {30} and len(spring) == len(set(spring))  # no moment twice, no gap
    autumn = sc.due_between("*/30 * * * *", BERLIN, at("2026-10-24T22:00:00+00:00"), at("2026-10-25T03:00:00+00:00"))
    gaps = {int((b - a).total_seconds() // 60) for a, b in zip(autumn, autumn[1:])}
    assert gaps == {30} and len(autumn) == len(set(autumn))  # the repeated hour has its two passes


def test_a_time_zone_that_is_not_utc_gives_the_owners_local_time():
    got = sc.next_after(sc.parse("0 18 * * 5"), "America/New_York", at("2026-12-12T00:00:00+00:00"))
    assert got == at("2026-12-18T23:00:00+00:00")  # 18:00 in New York in winter


def test_latest_due_after_a_long_stop_is_one_time():
    c = sc.parse("0 * * * *")
    first = at("2026-12-01T10:00:00+00:00")
    assert sc.latest_due(c, "UTC", first, at("2026-12-01T15:30:00+00:00")) == at("2026-12-01T15:00:00+00:00")
    assert sc.latest_due(c, "UTC", first, first) == first


def test_more_often_compares_the_pace():
    assert sc.more_often("0 18 * * 5", "0 18 * * *") and sc.more_often("0 * * * *", "*/15 * * * *") and sc.more_often("0 18 * * 5", "not a rule")
    assert not sc.more_often("0 18 * * *", "0 18 * * 5") and not sc.more_often("0 18 * * 5", "30 18 * * 5") and not sc.more_often("0 18 * * 5", "0 18 * * 5")


# ---------------------------------------------------------------- the manifest
def test_a_good_schedule_has_no_problem_and_the_schema_knows_the_field():
    assert [p for p in mf.validate(man(digest=sched())) if p.code.startswith("schedule") or p.path.startswith("/schedules")] == []


def test_validate_names_each_mistake():
    assert ("schedule_cron", "/schedules/a/cron") in codes(man(a=sched("0 18 * *")))
    assert ("schedule_step", "/schedules/a/cron") in codes(man(a=sched("* * * * *")))
    assert ("schedule_step", "/schedules/a/cron") in codes(man(a=sched("*/10 * * * *")))
    assert ("schedule_count", "/schedules") in codes(man(**{f"s{i}": sched() for i in range(11)}))
    assert codes(man(**{f"s{i}": sched() for i in range(10)})) == []
    assert ("schema", "/schedules") in codes(man(**{"Bad Name": sched()}))
    assert any(c == "schema" and p.startswith("/schedules/a") for c, p in codes(man(a={"cron": "0 18 * * 5"})))  # no title
    msg = next(p.message for p in mf.validate(man(a=sched("* * * * *"))) if p.code == "schedule_step")
    assert "15 minutes" in msg and "1 minute" in msg


def test_a_remote_or_no_code_extension_cannot_have_schedules():
    remote = {"schema": 1, "id": "io.example.r", "name": "R", "version": "1.0.0", "kind": "remote", "url": "https://r.example.com", "summary": "x", "schedules": {"a": sched()}}
    assert any(p.code == "kind_field" and p.path == "/schedules" for p in mf.validate(remote))


def test_an_update_that_adds_or_speeds_up_a_schedule_grows():
    old = man(digest=sched("0 18 * * 5"))
    assert risk.grows(man(), man(digest=sched()))  # a new schedule
    assert risk.grows(old, man(digest=sched("0 18 * * *")))  # more often
    assert risk.grows(old, man(digest=sched("0 18 * * 5"), other=sched()))
    assert not risk.grows(old, man(digest=sched("0 18 * * 5", "Another title")))  # only words
    assert not risk.grows(old, man(digest=sched("0 9 * * 1")))  # same pace, another day
    assert not risk.grows(old, man())  # removed


# ---------------------------------------------------------------- the scanner
CODE = '''
from texzel_ext import Extension, More
ext = Extension()

@ext.schedule("digest")
def digest(ctx, run):
    return More(after=5) if ctx.state.get("n", 0) < 2 else None
'''


def scan_of(code, manifest):
    return scanlib.scan({"code/main.py": code.encode()}, manifest)


def test_the_scanner_reports_schedules_and_a_matching_manifest_passes():
    r = scan_of(CODE, man(digest=sched()))
    assert r.schedules == ["digest"] and r.ok and r.to_dict()["schedules"] == ["digest"]


def test_a_declared_schedule_without_a_handler_is_an_error():
    r = scan_of("from texzel_ext import Extension\next = Extension()\n", man(digest=sched()))
    assert not r.ok and [p.code for p in r.problems() if p.level == "error"] == ["scan_schedule_missing"]


def test_a_handler_without_a_declaration_is_an_error():
    r = scan_of(CODE, man())
    assert not r.ok and [u.name for u in r.undeclared] == ["digest"] and "schedules" in r.problems()[0].fix


# ---------------------------------------------------------------- the handler, the harness, the protocol
def make_ext(limit=None):
    ext = Extension()

    @ext.schedule("digest")
    def digest(ctx, run):
        n = ctx.state.get("n", 0) + 1
        ctx.state.set("n", n)
        ctx.state.set("seen", run.scheduled_for.isoformat())
        if limit is None and n < 3 or limit == "forever":
            return More(after=5)
        return None
    return ext


def test_more_asks_for_the_next_call_with_the_saved_state():
    h = Harness(make_ext(), manifest=man(digest=sched()))
    out = h.run_schedule("digest", "2026-12-18T18:00:00+00:00")
    assert out.ok and out.calls == 3 and out.waits == [5, 5] and out.stopped == "" and h.state["n"] == 3
    assert h.state["seen"] == "2026-12-18T18:00:00+00:00"


def test_a_handler_that_never_stops_is_stopped_at_200_calls():
    h = Harness(make_ext("forever"), manifest=man(digest=sched()))
    out = h.run_schedule("digest")
    assert out.calls == sc.MAX_CALLS and out.stopped == "calls" and out.ok


def test_a_run_that_asks_for_long_waits_is_stopped_at_six_hours():
    ext = Extension()
    ext.schedule("digest")(lambda ctx, run: More(after=900))
    out = Harness(ext, manifest=man(digest=sched())).run_schedule("digest")
    assert out.stopped == "time" and out.calls == 25  # 24 waits of 15 minutes are 6 hours, the 25th passes it


def test_a_failure_ends_the_run_and_keeps_the_state_of_the_calls_that_worked():
    ext = Extension()

    @ext.schedule("digest")
    def digest(ctx, run):
        ctx.state.set("n", ctx.state.get("n", 0) + 1)
        if run.call == 2:
            raise RuntimeError("boom")
        return More(after=5)
    h = Harness(ext, manifest=man(digest=sched()))
    out = h.run_schedule("digest")
    assert not out.ok and out.error == "try_again" and out.calls == 2 and h.state == {"n": 1}


def test_run_gets_its_name_the_catch_up_flag_and_the_call_count():
    seen = []
    ext = Extension()
    ext.schedule("digest")(lambda ctx, run: seen.append((run.name, run.catch_up, run.manual, run.call, run.first)))
    Harness(ext, manifest=man(digest=sched())).run_schedule("digest", catch_up=True)
    assert seen == [("digest", True, False, 1, True)]


def test_more_refuses_a_wait_that_is_not_in_range():
    for bad in (0, -1, 901, 1.5, True, "5", None):
        with pytest.raises(ValueError):
            More(after=bad)
    assert More().after == 5 and More(after=900).after == 900


def test_a_fake_clock_runs_the_handler_once_for_each_due_time():
    ext = Extension()
    times = []
    ext.schedule("digest")(lambda ctx, run: times.append(run.scheduled_for))
    h = Harness(ext, manifest=man(digest=sched("0 18 * * 5")))
    outs = h.run_due("digest", "2026-12-01T00:00:00+00:00", "2026-12-31T00:00:00+00:00")
    assert len(outs) == 4 and [t.day for t in times] == [4, 11, 18, 25] and all(t.hour == 18 for t in times)


def test_an_unknown_schedule_is_refused_without_a_call():
    out = Harness(Extension(), manifest=man(digest=sched())).run_schedule("nope")
    assert not out.ok and out.error == "refused"


def test_the_protocol_calls_the_handler_and_answers_more(tmp_path):
    ext = make_ext()
    make = make_ctx_factory({"id": "io.example.x", "version": "1.0.0"}, tmp_path / "state.json")
    body = {"run": {"name": "digest", "scheduled_for": "2026-12-18T18:00:00Z", "catch_up": True, "call": 1}}
    r = dispatch(ext, {"id": "x"}, "/schedules/digest", body, make)
    assert r.status == 200 and r.body == {"more": {"after": 5}} and r.state == {"n": 1, "seen": "2026-12-18T18:00:00+00:00"}
    r = dispatch(ext, {"id": "x"}, "/schedules/none", body, make)
    assert r.status == 404
    done = Extension()
    done.schedule("digest")(lambda ctx, run: None)
    assert dispatch(done, {"id": "x"}, "/schedules/digest", body, make).body == {}


def test_run_from_dict_and_back():
    r = sc.Run.from_dict({"name": "digest", "scheduled_for": "2026-12-18T18:00:00Z", "catch_up": True, "call": 3})
    assert r.scheduled_for == at("2026-12-18T18:00:00+00:00") and r.catch_up and r.call == 3 and not r.first
    assert sc.Run.from_dict(r.to_dict()) == r
    assert datetime.now(UTC) - sc.Run.from_dict({"name": "x"}).scheduled_for < timedelta(seconds=5)
