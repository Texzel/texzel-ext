"""Tiny Todo for Texzel: confirmed tasks go out, and tasks finished in Tiny Todo come back as done."""

from texzel_ext import Health, Item, Items, NeedsSignIn, Option, RateLimited, Refused, TaskConnector, TryAgain

API = "https://api.tinytodo.example/v1"


def item_of(todo: dict) -> Item:
    """One Tiny Todo item, in the form Texzel compares."""
    return Item(
        id=todo["id"],
        title=todo["title"],
        due=todo.get("due") or "",
        done=bool(todo.get("done")),
        updated=todo.get("updated_at", ""),
        deleted=bool(todo.get("deleted")),
    )


class TinyTodo(TaskConnector):
    def call(self, ctx, method: str, path: str, **kwargs) -> dict:
        """One request to Tiny Todo. Each answer that is not a success becomes the error that tells Texzel what to do."""
        r = ctx.http.request(method, API + path, **kwargs)
        if r.status_code in (401, 403):
            raise NeedsSignIn("Tiny Todo did not accept your API key. Sign in again.")
        if r.status_code == 429:
            raise RateLimited(after=int(r.headers.get("retry-after", "60")))
        if r.status_code >= 500:
            raise TryAgain(f"Tiny Todo answered {r.status_code}.")
        if r.status_code >= 400:
            raise Refused(f"Tiny Todo refused the request: {r.text[:200]}")
        return r.json() if r.content else {}

    def create(self, ctx, task) -> Item:
        body = {"title": task.title, "due": task.due or None, "note": task.notes, "client_key": ctx.idempotency_key}
        return item_of(self.call(ctx, "POST", f"/lists/{ctx.settings['list']}/todos", json=body))

    def update(self, ctx, item_id: str, task) -> Item:
        body = {"title": task.title, "due": task.due or None, "done": task.done}
        return item_of(self.call(ctx, "PATCH", f"/todos/{item_id}", json=body))

    def delete(self, ctx, item_id: str) -> None:
        self.call(ctx, "DELETE", f"/todos/{item_id}")

    def list_items(self, ctx) -> Items:
        since = ctx.state.get("since", "")
        got = self.call(ctx, "GET", f"/lists/{ctx.settings['list']}/todos", params={"since": since} if since else None)
        ctx.state.set("since", got["now"])
        return Items([item_of(t) for t in got["todos"]], complete=not since)


ext = TinyTodo()


@ext.test
def check(ctx) -> Health:
    ext.call(ctx, "GET", "/lists")
    return Health.ok()


@ext.options("list")
def lists(ctx) -> list[Option]:
    return [Option(value=x["id"], label=x["name"]) for x in ext.call(ctx, "GET", "/lists")["lists"]]
