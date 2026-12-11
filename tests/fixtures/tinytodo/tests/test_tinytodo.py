from texzel_ext.testing import Harness

from tinytodo import ext

TODO = {"id": "t1", "title": "Send Priya the budget report", "due": "2026-12-01", "done": False, "updated_at": "2026-11-27T09:00:00Z"}


def harness() -> Harness:
    return Harness(ext, settings={"list": "inbox"}, secrets={"auth": "test-key"})


def test_a_confirmed_task_becomes_one_todo():
    h = harness()
    h.http.post("https://api.tinytodo.example/v1/lists/inbox/todos").respond(201, json=TODO)
    item = h.create(h.task(text="Send Priya the budget report", due="2026-12-01"))
    assert item.id == "t1"
    sent = h.http.calls[0]
    assert sent.json["title"] == "Send Priya the budget report"
    assert sent.json["client_key"] == h.last_idempotency_key
    assert sent.headers["authorization"] == "Bearer test-key"  # the proxy adds it, and the harness acts as the proxy


def test_a_todo_done_in_tiny_todo_comes_back_as_done():
    h = harness()
    h.http.get("https://api.tinytodo.example/v1/lists/inbox/todos").respond(200, json={"todos": [TODO | {"done": True}], "now": "2026-11-27T09:05:00Z"})
    items = h.list_items()
    assert items.complete and items.items[0].done
    assert h.state["since"] == "2026-11-27T09:05:00Z"


def test_a_refused_key_means_needs_sign_in():
    h = harness()
    h.http.get("https://api.tinytodo.example/v1/lists").respond(401)
    assert h.test().state == "needs_auth"
