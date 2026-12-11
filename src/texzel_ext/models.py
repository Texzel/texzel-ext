"""The plain values that handlers get and return."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Task:
    """A confirmed task in the form Texzel sends to a task connector."""

    title: str = ""
    due: str = ""
    notes: str = ""
    done: bool = False
    id: int = 0
    recording_id: str = ""

    @property
    def text(self) -> str:
        return self.title


@dataclass
class Item:
    """One item at the outside service, in the form Texzel compares."""

    id: str
    title: str = ""
    due: str = ""
    done: bool = False
    updated: str = ""
    completed: str = ""
    deleted: bool = False
    version: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Item":
        names = cls.__dataclass_fields__
        return cls(**{k: v for k, v in d.items() if k in names})


@dataclass
class Link:
    """What Texzel knows of an item, in `update` and `delete` (`ctx.link`)."""

    item_id: str = ""
    version: str = ""
    done: bool = False
    origin: str = "local"  # local: the connector made the item. remote: it came from the service


@dataclass
class Items:
    """What `list_items` returns. `complete=True` means the list holds every item (the first read), so an item that is missing was deleted."""

    items: list[Item] = field(default_factory=list)
    complete: bool = False

    def to_dict(self) -> dict:
        return {"items": [i.to_dict() for i in self.items], "complete": self.complete}


@dataclass
class CalendarEvent:
    """A calendar event as Texzel keeps it. There is no field for notes, place or body, on purpose."""

    id: str
    title: str
    start: str
    end: str
    people: list[str] = field(default_factory=list)
    calendar: str = ""
    all_day: bool = False
    private: bool = False
    attendees: list = field(default_factory=list)  # [{"name", "email"}] of the people invited. Texzel keeps them with the event, as the names in `people` are shown

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CalendarEntry:
    """An entry that Texzel asks a calendar source to make (`calendar:write`). `minutes_before` is the popup reminder. There is no field for people, so nobody is invited."""

    summary: str
    start: str  # ISO 8601
    end: str = ""  # ISO 8601. Empty means one hour after `start`
    description: str = ""
    minutes_before: int = 0
    key: str = ""  # the same on each try of the same entry, so give it to the service

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "CalendarEntry":
        names = cls.__dataclass_fields__
        return cls(**{k: v for k, v in d.items() if k in names and v is not None})


@dataclass
class Option:
    value: str
    label: str

    def to_dict(self) -> dict:
        return {"value": self.value, "label": self.label}


@dataclass
class Health:
    """The result of the Test button. `state` is one of ok, needs_auth, unreachable, rate_limited, misconfigured."""

    state: str = "ok"
    detail: str = ""

    @classmethod
    def ok(cls, detail: str = "") -> "Health":
        return cls("ok", detail)

    @classmethod
    def needs_auth(cls, detail: str = "") -> "Health":
        return cls("needs_auth", detail)

    @classmethod
    def unreachable(cls, detail: str = "") -> "Health":
        return cls("unreachable", detail)

    @classmethod
    def rate_limited(cls, detail: str = "") -> "Health":
        return cls("rate_limited", detail)

    @classmethod
    def misconfigured(cls, detail: str = "") -> "Health":
        return cls("misconfigured", detail)

    def to_dict(self) -> dict:
        return {"health": self.state, "detail": self.detail}


@dataclass
class Decision:
    """What a before hook answers. `kind` is allow, modify or stop."""

    kind: str = "allow"
    patch: dict = field(default_factory=dict)
    reason: str = ""
    redactions: list = field(default_factory=list)

    @classmethod
    def allow(cls) -> "Decision":
        return cls("allow")

    @classmethod
    def modify(cls, patch: dict, redactions: list | None = None) -> "Decision":
        return cls("modify", patch=patch, redactions=redactions or [])

    @classmethod
    def stop(cls, reason: str) -> "Decision":
        return cls("stop", reason=reason)

    def to_dict(self) -> dict:
        return {"decision": self.kind, "patch": self.patch, "reason": self.reason, "redactions": self.redactions}


@dataclass
class Event:
    id: str
    type: str
    v: int = 1
    entity: str = ""
    occurred_at: str = ""
    actor: str = "system"
    correlation_id: str | None = None
    payload: dict = field(default_factory=dict)
    replay: bool = False

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        return cls(id=d.get("id", ""), type=d["type"], v=int(d.get("v", 1)), entity=d.get("entity", ""), occurred_at=d.get("occurred_at", ""), actor=d.get("actor", "system"),
                   correlation_id=d.get("correlation_id"), payload=d.get("payload", {}), replay=bool(d.get("replay", False)))

    def to_dict(self) -> dict:
        return asdict(self)
