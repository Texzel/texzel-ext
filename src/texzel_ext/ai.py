"""`ctx.ai`: ask the AI model that the owner set up on the Texzel server (the `permissions.ai` permission).

```python
@ext.on("recording.processed")
def on_processed(ctx, event):
    text = ctx.ai.ask("Give a title of 5 words for this note: ...")                    # text
    data = ctx.ai.ask("Pull out the names.", schema={"type": "object", "properties": {"names": {"type": "array", "items": {"type": "string"}}}})  # data
```

The extension never sees a key, an address or a model name, and it cannot pick a provider. There are no tools, no files and no streaming. The prompt goes to the model
alone: it holds nothing of the owner's own chats, prompts or instructions. The server counts each call against a daily limit that the owner sets (the owner may set none: 0 means no limit), and it stops a call
that the owner's data level does not allow. The limits below are the same on the server and in the test harness.
"""

from __future__ import annotations

import json
from typing import Any

from .errors import AiBadAnswer, AiLimitReached, AiModelOff, AiNotAllowed, AiTimeout, AiTooLong, Refused, TryAgain

__all__ = ["Ai", "check_request", "check_schema", "default_tokens", "estimate_tokens"]

# The defaults, and the tops for what a manifest ASKS for. The owner changes the daily limits on the extension's page with no top, and 0 there means no limit (`texzel_ext.limits`).
DEFAULT_REQUESTS = 20
DEFAULT_TOKENS = 40_000
MAX_ASKED_REQUESTS = 500  # the most that `permissions.ai_requests_per_day` may ask for. It is never 0
MAX_ASKED_TOKENS = 1_000_000  # the tokens that go with that many requests
MAX_PROMPT_CHARS = 20_000
MAX_SYSTEM_CHARS = 4_000
MAX_SCHEMA_CHARS = 8_000
DEFAULT_ANSWER_TOKENS = 512
MAX_ANSWER_TOKENS = 4_096
TIME_LIMIT_S = 60
ROUTE = "/api/v1/ext-ai/ask"
SCOPE = "ai:ask"

# Schemas: a small, closed set of keywords. No `$ref`, no `pattern` (a pattern from an author would run on text from a model), no `anyOf`.
SCHEMA_KEYS = frozenset({"type", "properties", "required", "items", "enum", "const", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems", "additionalProperties",
                         "description", "title"})
SCHEMA_TYPES = frozenset({"object", "array", "string", "number", "integer", "boolean", "null"})
SCHEMA_MAX_DEPTH = 6
SCHEMA_MAX_NODES = 150
SCHEMA_MAX_PROPERTIES = 40
SCHEMA_MAX_ENUM = 100
_SCALARS = (str, int, float, bool, type(None))


def estimate_tokens(text: str) -> int:
    """A cheap count that the server and the harness share: one token for each 3 characters, rounded up. It is an estimate, never a bill."""
    return (len(text) + 2) // 3


def default_tokens(requests: int) -> int:
    """The daily token limit that goes with a number of requests that a manifest asked for: 2,000 for each request, never under the default and never over `MAX_ASKED_TOKENS`.
    A new extension starts at this number. The owner may set another, or none (0)."""
    return min(MAX_ASKED_TOKENS, max(DEFAULT_TOKENS, requests * 2000))


def check_schema(schema: Any) -> None:
    """Raise `ValueError` (the message is plain words) when a schema is not one that Texzel will use."""
    if not isinstance(schema, dict):
        raise ValueError("The schema must be an object.")
    try:
        size = len(json.dumps(schema, sort_keys=True))
    except (TypeError, ValueError) as e:
        raise ValueError("The schema must be plain JSON.") from e
    if size > MAX_SCHEMA_CHARS:
        raise ValueError(f"The schema is over {MAX_SCHEMA_CHARS} characters.")
    count = [0]

    def walk(node: Any, depth: int) -> None:
        if not isinstance(node, dict):
            raise ValueError("Every part of the schema must be an object.")
        count[0] += 1
        if depth > SCHEMA_MAX_DEPTH:
            raise ValueError(f"The schema is more than {SCHEMA_MAX_DEPTH} levels deep.")
        if count[0] > SCHEMA_MAX_NODES:
            raise ValueError(f"The schema has more than {SCHEMA_MAX_NODES} parts.")
        for key, value in node.items():
            if key not in SCHEMA_KEYS:
                raise ValueError(f"The schema keyword {str(key)[:40]!r} is not supported. Use only: {', '.join(sorted(SCHEMA_KEYS))}.")
            if key == "type":
                kinds = value if isinstance(value, list) else [value]
                if not kinds or not all(isinstance(k, str) and k in SCHEMA_TYPES for k in kinds):
                    raise ValueError("The schema type must be object, array, string, number, integer, boolean or null.")
            elif key == "properties":
                if not isinstance(value, dict) or len(value) > SCHEMA_MAX_PROPERTIES:
                    raise ValueError(f"properties must be an object with at most {SCHEMA_MAX_PROPERTIES} names.")
                for sub in value.values():
                    walk(sub, depth + 1)
            elif key == "items":
                walk(value, depth + 1)
            elif key == "required":
                if not isinstance(value, list) or not all(isinstance(x, str) for x in value) or len(value) > SCHEMA_MAX_PROPERTIES:
                    raise ValueError("required must be a list of names.")
            elif key == "enum":
                if not isinstance(value, list) or not value or len(value) > SCHEMA_MAX_ENUM or not all(isinstance(x, _SCALARS) for x in value):
                    raise ValueError(f"enum must be a list of 1 to {SCHEMA_MAX_ENUM} plain values.")
            elif key == "const":
                if not isinstance(value, _SCALARS):
                    raise ValueError("const must be a plain value.")
            elif key == "additionalProperties":
                if not isinstance(value, bool):
                    raise ValueError("additionalProperties must be true or false.")
            elif key in ("minimum", "maximum"):
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError(f"{key} must be a number.")
            elif key in ("minLength", "maxLength", "minItems", "maxItems"):
                if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100_000:
                    raise ValueError(f"{key} must be a whole number from 0 to 100000.")
            elif not isinstance(value, str) or len(value) > 300:  # description, title
                raise ValueError(f"{key} must be text of at most 300 characters.")

    walk(schema, 1)


def check_request(prompt: Any, system: Any = "", schema: Any = None, max_tokens: Any = DEFAULT_ANSWER_TOKENS) -> None:
    """The size and shape rules of one request, the same on the server and in the harness. Raises `AiTooLong` or `Refused`."""
    if not isinstance(prompt, str) or not prompt.strip():
        raise Refused("The prompt must be text and cannot be empty.")
    if not isinstance(system, str):
        raise Refused("The system text must be text.")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise AiTooLong(f"The prompt is over {MAX_PROMPT_CHARS} characters.")
    if len(system) > MAX_SYSTEM_CHARS:
        raise AiTooLong(f"The system text is over {MAX_SYSTEM_CHARS} characters.")
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
        raise Refused("max_tokens must be a whole number of 1 or more.")
    if max_tokens > MAX_ANSWER_TOKENS:
        raise AiTooLong(f"max_tokens is over {MAX_ANSWER_TOKENS}.")
    if schema is not None:
        try:
            check_schema(schema)
        except ValueError as e:
            raise Refused(str(e)) from e


class Ai:
    """`ctx.ai` (the `ai` permission). One method, `ask`."""

    def __init__(self, api: Any):
        self.api = api

    def ask(self, prompt: str, *, system: str = "", schema: dict | None = None, max_tokens: int = DEFAULT_ANSWER_TOKENS) -> Any:
        """Ask the owner's model one question. Gives the answer as text, or, with `schema`, as data that matches the schema (a dict, a list, a number and so on).

        `max_tokens` is the most the answer may hold (up to 4096). The call counts against the daily limit of requests and tokens. Raises:

        * `AiNotAllowed`: no `permissions.ai`, or the owner paused it. Never retry.
        * `AiLimitReached`: the daily limit is used. `resets_at` says when the next day starts.
        * `AiModelOff`: no model is set, the owner's data level does not allow it, or the model is busy with the owner's own work. Try later.
        * `AiTooLong`: the prompt, the system text, the schema or `max_tokens` is over a limit.
        * `AiTimeout`: the model did not answer in 60 seconds.
        * `AiBadAnswer`: the answer did not match the schema.
        """
        check_request(prompt, system, schema, max_tokens)
        body: dict[str, Any] = {"prompt": prompt, "max_tokens": max_tokens}
        if system:
            body["system"] = system
        if schema is not None:
            body["schema"] = schema
        r = self.api.post(ROUTE, json=body)
        if r.status_code != 200:
            raise _error_of(r)
        try:
            answer = r.json()
        except ValueError as e:
            raise TryAgain("The server sent an answer that Texzel could not read.") from e
        if schema is not None:
            return answer.get("data")
        return str(answer.get("text", ""))


def _error_of(r) -> Exception:
    """The SDK error for an answer of the server. The server writes its own plain words, so the text is safe to show. It never holds a provider's text, a key or an address."""
    try:
        j = r.json()
        if not isinstance(j, dict):
            j = {}
    except ValueError:
        j = {}
    code = str(j.get("error", ""))
    text = str(j.get("message", ""))[:300]
    if r.status_code == 403 or code in ("not_allowed", "paused"):
        return AiNotAllowed(text or "This extension may not use the AI model. Add ai: true to permissions, or the owner paused it.")
    if r.status_code == 429:
        after = j.get("after")
        return AiLimitReached(text, after=int(after) if isinstance(after, (int, float)) and not isinstance(after, bool) else 3600, resets_at=str(j.get("resets_at", "")))
    if r.status_code == 413 or code == "too_long":
        return AiTooLong(text or "The request is over a limit.")
    if r.status_code == 504 or code == "timeout":
        return AiTimeout(text or "The model did not answer in time.")
    if code == "bad_answer":
        return AiBadAnswer(text or "The answer did not match the schema.")
    if r.status_code == 422:
        return Refused(text or "The request was refused.")
    if r.status_code == 503 or code in ("model_off", "busy"):
        return AiModelOff(text or "No AI model can answer now.")
    if r.status_code >= 500:
        return TryAgain(f"The server answered {r.status_code}.")
    return Refused(text or f"The server refused the request ({r.status_code}).")
