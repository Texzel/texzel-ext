"""`ctx.api` and a 429 (H6): the SDK waits for the `Retry-After` and tries again, 3 times at most."""

import httpx

from texzel_ext.runner import RetryTransport


def client(answers: list[int], sleeps: list[float], retry_after: str = "1"):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        code = answers[min(len(calls) - 1, len(answers) - 1)]
        return httpx.Response(code, headers={"retry-after": retry_after} if code == 429 else {}, json={"n": len(calls)})

    return httpx.Client(base_url="http://texzel.test", transport=RetryTransport(httpx.MockTransport(handler), sleep=sleeps.append)), calls


def test_a_429_is_waited_out_and_the_call_goes_through():
    sleeps: list[float] = []
    c, calls = client([429, 429, 200], sleeps, retry_after="2")
    r = c.post("/api/v1/tasks", json={"text": "x"})
    assert r.status_code == 200 and len(calls) == 3 and sleeps == [2.0, 2.0]
    assert all(x.content == calls[0].content for x in calls)  # the same body each time


def test_three_retries_at_most_and_the_wait_is_cut_to_five_seconds():
    sleeps: list[float] = []
    c, calls = client([429], sleeps, retry_after="60")
    assert c.get("/api/v1/tasks").status_code == 429
    assert len(calls) == 4 and sleeps == [5.0, 5.0, 5.0]


def test_another_answer_is_never_tried_again():
    sleeps: list[float] = []
    c, calls = client([503], sleeps)
    assert c.get("/api/v1/tasks").status_code == 503 and len(calls) == 1 and sleeps == []
