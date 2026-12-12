"""Event scopes in the SDK: the same cut as the server (`texzel_server/eventscope.py`), the `event_scope` warning of `texzel ext validate` and the cut in the test harness."""

import json

from texzel_ext import eventscope, fixtures, manifest as mf
from texzel_ext.ext import Extension
from texzel_ext.testing import Harness


def man(events, data=()):
    return {"schema": 1, "id": "io.example.x", "name": "X", "version": "1.0.0", "kind": "code", "entry": "main:ext", "summary": "x", "events": events,
            "permissions": {"data": list(data)}}


def warn(manifest):
    return [p for p in mf.validate(manifest) if p.code == "event_scope"]


def test_the_table_has_rows_and_the_owner_word():
    t = eventscope.table()
    assert t["owner"] == "owner" and t["rows"] and "recording_id" in t["global_open"]


def test_a_reader_without_the_scope_gets_the_event_without_the_field():
    ev = fixtures.load("task.confirmed")
    cut = eventscope.cut_event(ev, set())
    assert "text" not in cut["payload"] and cut["payload"]["redacted"] == ["text"] and cut["payload"]["task_id"] == ev["payload"]["task_id"]
    full = eventscope.cut_event(ev, {"tasks:read"})
    assert full["payload"]["text"] == ev["payload"]["text"] and "redacted" not in full["payload"]


def test_an_event_that_needs_a_scope_as_a_whole_is_not_sent_without_it():
    ev = fixtures.load("instruction.received")
    assert eventscope.cut_event(ev, set()) is None
    assert eventscope.cut_event(ev, {"instruction:read"}) == ev


def test_a_type_that_is_not_in_the_table_is_hidden_and_an_own_event_is_sent_whole():
    assert eventscope.view("zzz.new", "zzz:1", {"zzz_id": 1}, {"tasks:read"}) is None
    ev = fixtures.load("extension.notice")
    got = eventscope.cut_event(ev, set(), ev["payload"]["extension"])
    assert got["payload"] == ev["payload"]


def test_validate_warns_with_the_text_of_the_plan():
    got = warn(man({"task.confirmed": 1}))
    assert len(got) == 1 and got[0].level == "warning" and got[0].path == "/events/task.confirmed"
    assert got[0].message == ("`task.confirmed` has `text`, which needs `tasks:read`. Without it Texzel sends the event with `text` left out and `\"redacted\": [\"text\"]`. "
                              "Add `tasks:read` to `permissions.data`, or do not read `text`.")
    assert warn(man({"task.confirmed": 1}, ["tasks:read"])) == []


def test_validate_names_each_type_of_a_glob_and_groups_the_fields_of_one_scope():
    got = warn(man({"task.*": 1}))
    paths = {p.path for p in got}
    assert "/events/task.confirmed" in paths and "/events/task.change_proposed" in paths
    change = next(p for p in got if p.path == "/events/task.change_proposed")
    assert "`change` and `reason`, which needs" in change.message or "`change` and `reason`" in change.message


def test_a_field_that_no_scope_opens_says_so():
    got = warn(man({"connector.connected": 1}, ["tasks:read"]))
    assert len(got) == 1 and "no scope opens" in got[0].message and "Do not read" in got[0].fix


def test_a_whole_event_gate_and_the_own_events_of_an_extension():
    gate = warn(man({"instruction.received": 1}))
    assert len(gate) == 1 and "instruction:read" in gate[0].message and "does not send the event at all" in gate[0].message
    assert warn(man({"extension.failed": 1})) == []


def test_every_event_of_the_schema_has_a_row_or_is_hidden_on_purpose():
    # the server test keeps the table and the schema in step; here every type must at least be decided one way
    for typ in eventscope.event_types():
        assert eventscope.row_of(typ) is not None, typ


def test_the_harness_cuts_a_sample_as_the_server_does_and_sends_a_payload_as_written():
    ext = Extension()
    seen = []
    ext.on("task.confirmed")(lambda ctx, ev: seen.append(dict(ev.payload)))
    h = Harness(ext, manifest=man({"task.confirmed": 1}))
    assert h.fire("task.confirmed").ok
    assert "text" not in seen[-1] and seen[-1]["redacted"] == ["text"]
    h2 = Harness(ext, manifest=man({"task.confirmed": 1}, ["tasks:read"]))
    assert h2.fire("task.confirmed").ok and seen[-1]["text"] == fixtures.load("task.confirmed")["payload"]["text"]
    assert h.fire("task.confirmed", payload={"task_id": 1, "text": "mine"}).ok and seen[-1]["text"] == "mine"


def test_the_harness_does_not_call_a_handler_for_an_event_the_server_would_not_send():
    ext = Extension()
    called = []
    ext.on("instruction.received")(lambda ctx, ev: called.append(1))
    out = Harness(ext, manifest=man({"instruction.received": 1})).fire("instruction.received")
    assert not out.ok and out.error == "not_sent" and not called
    assert json.dumps(out.message)
