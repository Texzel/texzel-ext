"""A fake of the AI route of a Texzel server, for the test harness: `h.ai`.

```python
h = Harness(ext)
h.ai.answer("A short title")                       # every call gets this text
h.ai.answers("one", "two")                         # the next calls get these, in order
h.ai.answer({"names": ["Ada"]})                    # data, for a call with schema=
h.ai.fail("model_off")                             # the next call fails: not_allowed, limit, model_off, timeout, bad_answer
h.ai.calls                                         # what the extension asked: prompt, system, schema, max_tokens
h.ai.requests_per_day = 3                          # the owner's daily limit (the manifest's number, or 20). 0 means no limit
h.ai.tokens_per_day = 0                            # the owner's daily limit of tokens. 0 means no limit
h.ai.next_day()                                    # the day changes, and the counters start again
```

No model is called, ever. The fake keeps the rules of the server that do not depend on the owner's machine: the sizes and the schema keywords, the daily limit of requests and
tokens, a paused extension, and the check of an answer against the schema.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx
import jsonschema

from . import risk
from .ai import TIME_LIMIT_S, check_request, default_tokens, estimate_tokens
from .errors import AiTooLong, ExtError, UnexpectedRequest

__all__ = ["AiCall", "FakeAi"]
__test__ = False

_FAILS = {
    "not_allowed": (403, {"error": "not_allowed", "message": "This extension may not use the AI model."}),
    "paused": (403, {"error": "paused", "message": "The owner paused the AI model for this extension."}),
    "limit": (429, {"error": "limit_requests", "message": "The daily limit for the AI model is used up.", "after": 3600, "resets_at": "2026-11-28T00:00:00+00:00"}),
    "model_off": (503, {"error": "model_off", "message": "No AI model is set, or your data level does not allow it."}),
    "busy": (503, {"error": "busy", "message": "The AI model is busy with other work. Try again later."}),
    "timeout": (504, {"error": "timeout", "message": f"The model did not answer in {TIME_LIMIT_S} seconds."}),
    "bad_answer": (502, {"error": "bad_answer", "message": "The answer did not match the schema."}),
}


@dataclass(frozen=True)
class AiCall:
    prompt: str
    system: str
    schema: dict | None
    max_tokens: int


class FakeAi:
    def __init__(self, manifest: dict):
        self.manifest = manifest
        self.calls: list[AiCall] = []
        self.requests_per_day = risk.ai_requests(manifest) or 20
        self.tokens_per_day = default_tokens(self.requests_per_day)
        self.paused = False
        self.used_requests = 0
        self.used_tokens = 0
        self._queue: list[Any] = []
        self._default: Any = None
        self._has_default = False
        self._fail: list[str] = []

    # ----- set up -----
    def answer(self, value: Any) -> "FakeAi":
        """Every call gets this answer (text, or data for a call with `schema`)."""
        self._default, self._has_default = value, True
        return self

    def answers(self, *values: Any) -> "FakeAi":
        """The next calls get these answers, one each, in order."""
        self._queue.extend(values)
        return self

    def fail(self, what: str) -> "FakeAi":
        """The next call fails with the answer of the server for `what`: one of not_allowed, paused, limit, model_off, busy, timeout, bad_answer."""
        if what not in _FAILS:
            raise ValueError(f"fail() takes one of {', '.join(_FAILS)}.")
        self._fail.append(what)
        return self

    def next_day(self) -> None:
        self.used_requests = self.used_tokens = 0

    # ----- the route -----
    def respond(self, request: httpx.Request) -> httpx.Response:
        try:
            body = json.loads(request.content or b"{}")
        except ValueError:
            return httpx.Response(422, json={"error": "bad_request", "message": "The request must be JSON."})
        if not isinstance(body, dict):
            return httpx.Response(422, json={"error": "bad_request", "message": "The request must be a JSON object."})
        prompt, system, schema, max_tokens = body.get("prompt"), body.get("system", ""), body.get("schema"), body.get("max_tokens", 512)
        try:
            check_request(prompt, system, schema, max_tokens)
        except AiTooLong as e:
            return httpx.Response(413, json={"error": "too_long", "message": e.message})
        except ExtError as e:
            return httpx.Response(422, json={"error": "bad_request", "message": e.message})
        self.calls.append(AiCall(prompt, system, schema, max_tokens))
        if self._fail:
            status, payload = _FAILS[self._fail.pop(0)]
            return httpx.Response(status, json=payload, headers={"x-texzel-limit": "daily"} if status == 429 else {})
        if self.paused:
            return _reply("paused")
        want = estimate_tokens(prompt + system) + max_tokens
        if (self.requests_per_day and self.used_requests >= self.requests_per_day) or (self.tokens_per_day and self.used_tokens + want > self.tokens_per_day):  # 0 is no limit
            status, payload = _FAILS["limit"]
            return httpx.Response(status, json=payload, headers={"x-texzel-limit": "daily"})
        if self._queue:
            value = self._queue.pop(0)
        elif self._has_default:
            value = self._default
        else:
            self.calls.pop()
            raise UnexpectedRequest("No AI answer was set. Add h.ai.answer(...) or h.ai.answers(...).")
        self.used_requests += 1
        self.used_tokens += want
        if schema is None:
            return httpx.Response(200, json={"text": value if isinstance(value, str) else json.dumps(value)})
        data = value
        if isinstance(value, str):
            try:
                data = json.loads(value)
            except ValueError:
                return _reply("bad_answer")
        try:
            jsonschema.Draft202012Validator(schema).validate(data)
        except jsonschema.ValidationError:
            return _reply("bad_answer")
        return httpx.Response(200, json={"data": data})


def _reply(what: str) -> httpx.Response:
    status, payload = _FAILS[what]
    return httpx.Response(status, json=payload)
