# The manifest

## A manifest

This is the `texzel-extension.yaml` that `texzel ext new demo --connector tasks --id io.github.alice.demo` writes:

```yaml
# texzel-extension.yaml
schema: 1
id: io.github.alice.demo
name: Demo
version: 0.1.0
summary: Sends your confirmed tasks to Demo, and marks them done when you finish them there.
kind: code
texzel: ">=0.2"
author: {name: Your name}
licence: Apache-2.0
source: https://example.com/your/repository
entry: demo:ext
connector:
  does: Tasks both ways
  sync: [tasks]
settings:
  list:
    type: string
    title: List
    help: The list that gets your tasks.
    required: true
auth:
  type: api_key
  label: API key
  help: Where the owner finds the key.
  inject: {host: api.example.com, header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com]
```

In short:

* `entry` names the Python object (`module:name`) that the server loads. `texzel` is the range of Texzel server versions it works with, written as a Python version specifier. `new` writes `>=0.2`. A server outside the range refuses the extension.
* `settings` are the values the owner fills in. `auth.inject` tells the egress proxy to put the key in the `Authorization` header of calls to `api.example.com`.
* `connector` says this extension keeps tasks in step with another service.
* `permissions.data` and `permissions.network` set the risk level. This one is `safe`.

A service that signs in with a code (the OAuth device flow) uses a different `auth` block, a `client_id` setting and `oauth_device: true`. This manifest passes `texzel ext validate` with level `moderate`. Only the parts that differ from the example above are shown:

```yaml
settings:
  client_id:
    type: string
    title: Client id
    help: The id of the app you registered at the service.
    required: true
auth:
  type: oauth2_device
  label: Sign in
  help: Register a public client app and paste its client id.
  device_url: https://login.example.com/oauth2/devicecode
  token_url: https://login.example.com/oauth2/token
  scopes: [Tasks.ReadWrite, offline_access]
  inject: {host: api.example.com, header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com, login.example.com]
  oauth_device: true
```

The `device_url` and `token_url` hosts must be in `network`. The owner types a short code on the service's page, and the extension never sees the tokens.

A service that signs in in the browser (OAuth 2 with PKCE) uses `auth.type: oauth2`, the settings `client_id` and `client_secret` (with `secret: true`) and the same `oauth_device: true`. The owner registers their own app at the service. Texzel sends the owner to the service, takes the answer at `<public_url>/extensions/<id>/oauth/callback` or from an address that the owner pastes, asks the `token_url` for the tokens, keeps them sealed and renews them. The extension never sees a token. `inject` may name up to 5 hosts, each in `network`, and the token is added only for them and only over `https`. This manifest passes `texzel ext validate` with level `moderate`:

```yaml
settings:
  client_id: {type: string, title: Client ID, required: true}
  client_secret: {type: string, title: Client secret, secret: true}
auth:
  type: oauth2
  authorize_url: https://accounts.example.com/oauth/authorize
  token_url: https://accounts.example.com/oauth/token
  revoke_url: https://accounts.example.com/oauth/revoke    # optional: sign out and removal send the token here
  issuer: https://accounts.example.com                     # optional: the answer must carry this iss
  scopes: [tasks.read, tasks.write]
  authorize_params: {access_type: offline, prompt: consent}   # a short list of names: access_type, prompt, login_hint, hd, include_granted_scopes, owner, user_scope, team, audience, resource, display, ui_locales, max_age
  client_auth: body                                        # or basic: the secret as basic sign in at the token address
  inject: {hosts: [api.example.com, tasks.example.com], header: Authorization, format: "Bearer {secret}"}
permissions:
  data: [tasks:read, tasks:write]
  network: [accounts.example.com, api.example.com, tasks.example.com]
  oauth_device: true
```

The names `redirect_uri`, `state`, `client_id`, `client_secret`, `scope`, `response_type`, `code_challenge` and `code_challenge_method` are set by Texzel and refused in `authorize_params`. The host of `token_url` and `revoke_url` must be in `network`, so the owner sees it on the permission screen. In tests, `FakeOAuthService("google" | "notion" | "slack")` plays the service, and `Harness(...).fake_sign_in()` and `texzel ext dev` fake the sign in. The Texzel server release that vendors this SDK runs this sign in.

The permissions that make a manifest `extreme` look like this. `credentials.direct` lists the hosts whose raw sign in tokens the extension may read (each host must also be in `network`, at most 5, and the official repo lists it only in Verified versions, see [How a server trusts a signing key](repos.md#how-a-server-trusts-a-signing-key)). `limits` raises the memory above the default 256 MB (`memory_mb` from 257 to 1024) or gives more CPU (`cpu: high`). An `extreme` manifest also needs `source` and an open source `licence`.

```yaml
permissions:
  data: [tasks:read, tasks:write]
  network: [api.example.com]
  background: true
  credentials:
    direct: [api.example.com]
  limits:
    memory_mb: 512
    cpu: high
```

The full list of fields is `texzel ext schema manifest`.

## Three kinds

The server runs an extension in one of three kinds, set by `kind` in the manifest:

* `code` is Python that the server runs.
* `remote` is your own HTTP service, called with signed requests.
* `no-code` is a manifest and templates.

## Schedules and event scopes

**Schedules.** `schedules: {digest: {cron: "0 18 * * 5", title: Weekly digest}}` in the manifest, and `@ext.schedule("digest")` on a function `(ctx, run)` in the code. The server owns the clock, in the owner's time zone, and calls the handler with a fresh token. `run` has `name`, `scheduled_for`, `catch_up`, `manual`, `call` and `first`. Return `More(after=5)` (1 to 900 seconds) to be called again with `ctx.state`, for a long job. It is not a failure. A run ends after 200 calls or 6 hours. The shortest step is 15 minutes and an extension has at most 10 schedules. Only code extensions have them. The scanner reports the schedules it finds (`ScanResult.schedules`), and a schedule without a handler, or a handler without a schedule, is an error. In tests, `Harness.run_schedule(name)`, `due_times(name, start, end, tz)` and `run_due(...)` run the handlers over a fake clock with no waiting. `texzel_ext.schedules` has the cron reader (`parse`, `next_after`, `due_between`, `describe`) that the server uses too. The full page is in the Texzel docs, "Schedules".

**Incoming webhooks.** `webhooks: {booking: {title: New booking, verify: {type: hmac_sha256, header: X-Signature, secret: signing_key}}}` in the manifest, and `@ext.webhook("booking")` on a function `(ctx, hook)` in the code. The server makes an address for each webhook, the owner turns it on, and the server checks every message before it stores anything or starts the extension: the method, the content type, the size (read at most 1 MB, pass on at most 64 kB, never cut), the signature or token with a constant time compare, the time, and a message it has seen. The check is a fixed list (`hmac_sha256`, `token`, `slack`, `github`, `stripe`, `microsoft_graph`), the secret is a sealed setting, and an author never writes the check as code. `hook` has `body` (bytes), `text`, `json()`, `content_type`, `headers`, `received_at` and `delivery_id`. A wrong message gets the same plain answer whatever the reason. A home server that cannot be reached from the internet should use a schedule. In tests, `Harness.webhook(name, body, signature="right"|"wrong"|"none")` and `Harness.fake_sender(name)` (with `.sign()`, `.challenge()` for Slack and `.validation()` for Microsoft Graph) run a message through the same check as the server. The full page is in the Texzel docs, "Incoming webhooks".

**Event scopes.** `texzel_ext.eventscope` reads `schemas/event-scopes.json`, the table of the server (`texzel_server/eventscope.py`) as data. `view` and `cut_event` give an event as the server sends it to an extension with the scopes of `permissions.data`. `Harness.fire` and `texzel ext fire` use it, so a field that needs a scope that you did not ask for is left out and `redacted` names it. A payload that the test passes is sent as written. `texzel ext validate` warns with `event_scope`.
