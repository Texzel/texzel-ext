# Repos, keys and revocation

## How a server trusts a signing key

A signature shows only that the holder of a key signed the package. The server decides which keys count:

* For a community version in the extension index, the key is the one in the extension's index file, pinned at its first version. A later version signed with another key fails the index check until a maintainer reviews the change.
* A Verified version (one that passed a review) is signed with the Texzel key. The same key must sign the index's `revoked.yaml` list. A server takes this key from Texzel's signed update list (see [The Texzel key in the signed update list](#the-texzel-key-in-the-signed-update-list)), so a rotated key needs no new server release.
* `texzel ext keygen` makes your key pair, and `texzel ext publish` puts your public key in your index file.
* For `texzel ext install` the SDK only sends the file. The owner then confirms it in the server's settings.

## Repos, format 1

`texzel_ext.repo` reads a repo in format 1, the format of `texzel-ext-repo-template` (`repo.json` and `repo.json.minisig`). A test builds catalogs with that template's own tool and reads them with this module, so the two stay byte compatible. This module only reads and checks. It starts no update: the owner decides, and nothing installs by itself.

| Name | What it does |
|---|---|
| `repo.fetch_and_verify(url, pinned_key=None, cache=None, now=None, allow_expired=False)` | Download `repo.json` and its signature over https (redirects only to https, at most 10 MB) and check them. `pinned_key` is one key, or a list of keys (the official repo, while its key is rotated). `cache` is a record or the path of a cache file. A local path is read only with `allow_local=True`. Returns a `RepoStatus`. |
| `repo.parse(raw, signature_text, pinned_key=None, cache=None, now=None, allow_expired=False)` | The same checks on bytes you already have. |
| `repo.verify_entry(doc, entry, package_bytes, signature_text, official=False, texzel_public=None)` | The install check of one listed version: SHA-256, signature of the extension key, manifest, permission list, level, `index.check_version(official=...)` and the scan. Returns problems. |
| `repo.fingerprint(key)`, `repo.fingerprint_matches(key, typed)` | The fingerprint the owner sees (SHA-256 of the key in groups of 8 characters), and the check of the first 8 characters that the owner types. |
| `RepoStatus` | `name`, `version`, `fingerprint`, `key`, `expires`, `state` (`ok`, `no_expiry` or `expired`), `notices`, `extensions`, `revoked`, `first_use`, `find(id, version)`, `cache()` (what to keep for the next fetch), `summary()`. |

A repo is refused with a `RepoError` (each has `.code` and `.problems`) when: its signature is not valid by the key in the file or the pinned key (`RepoSignatureError`); the key is not the pinned one (`RepoKeyChanged`, with `old_fingerprint` and `new_fingerprint`, so the server can ask the owner; pass the new key as `pinned_key` once the owner typed its fingerprint); the version is lower than the cached one (`RepoWentBack`) or the same with other bytes (`RepoChanged`); the list has expired (`RepoExpired`, unless `allow_expired=True`) or `expires` is more than 90 days after `generated` (`RepoTooLong`); the format, the lists or an extension entry are wrong (`RepoFormatError`); or the address cannot be read (`RepoFetchError`). A repo with no `expires` is valid, and `state` is `no_expiry` with the notice "This repo does not prove its list is current." A community repo's `revoked` list applies only to versions installed from that repo.

`index.check_version(doc, entry, manifest, official=True)`: the default keeps the official rules, where hooks, `tier: system` and `credentials.direct` need a Verified version. With `official=False` (a community repo or a file) they are allowed, and the server shows the owner a risk screen first. `risk.powerful(manifest)` lists the features that put a version behind that screen (hooks, the System tier, every Extreme permission, the device camera and microphone).

**Per host `sends`.** An item of `permissions.network` is a host name, or an object with the data the author says goes there:

```yaml
permissions:
  data: [tasks:read, transcript:read]
  network:
    - api.example.com
    - {host: sync.example.com, sends: [tasks:read], why: Sync with your Example account.}
```

`sends` must be a subset of `permissions.data` (else `network_sends`), and a host may be listed once (`network_duplicate`). A plain host name means the host can get anything the extension reads. `sends` is the author's statement. Texzel cannot see inside a request, and the sandbox holds the data scopes, not the split per host. `risk.hosts(manifest)`, `risk.network_items(manifest)` and `risk.effective_sends(manifest, host)` read both forms. `risk.grows` counts more `sends` for an allowed host as growth.

**Risky combinations.** `risk.combinations(manifest)` returns a list of `Line(id, text, hosts)`, one for each row. The server and `validate` use the same function. `{host}` lists the hosts that the item's `sends` allows (all hosts for a plain host, the remote host for a remote extension, and "any server it chooses" for `network_any`).

| Combination | Line |
|---|---|
| `transcript:read` and an outside host or a remote extension | **It can send everything you said to {host}.** |
| `audio:read` and an outside host | **It can send your recordings to {host}.** |
| `instruction:read` and an outside host | **It can send what you ask Texzel to do to {host}.** |
| `images:read` and an outside host | **It can send your pictures and the text in them to {host}.** |
| `calendar:read` and an outside host | **It can send who you meet and when to {host}.** |
| `device:mic` or `device:camera` and an outside host | **It can record with your device and send it to {host}.** |
| `background` and `network_any` | **It can send data at any time, to servers it chooses, with no action from you.** |
| `credentials.direct` and `network_any` | **It can use your sign in at {service} from any server on the internet.** |
| A before hook with `fields` and an outside host | **It can change your data and report it to {host}.** |

`texzel ext push FILE --server URL --token TOKEN` sends a built package (and its `.minisig` when it sits next to it, or `--signature FILE`) to `POST /api/v1/extensions/{id}/incoming` on the server. It scans the package first, and does not send what the server would refuse. The token needs the `extensions:push` scope that the owner makes on the extension's page. A push only puts the file in the extension's incoming slot. Nothing is installed or changed until the owner looks at it on the server and presses Update.

## The extension index

The extension index is a git repository with one file per extension (`extensions/<id>.yaml`) and a signed list of revoked versions (`revoked.yaml`). An extension's file holds its name, kind, author, source address and public key, and one entry per version. An entry holds the package address, its SHA-256, the signature address, the risk level and the permission list.

To submit a version:

1. Run `texzel ext package` and `texzel ext sign`, and put the `.tzx` and `.minisig` files at a stable https address, such as a release of your repository.
2. Run `texzel ext publish --artifact-url ADDRESS --index GIT_ADDRESS`. It pushes a branch that holds your file. You open the pull request on your code host.
3. The index CI runs `texzel ext index-check` on the pull request. It reports a problem when:
   * the file does not fit the index schema, or its name is not the extension id;
   * the id does not belong to the account of the pull request (`io.github.<account>.<name>`);
   * the key differs from the one pinned at the first version;
   * the package is missing, or its SHA-256 or signature does not match;
   * the manifest in the package differs from the index entry, fails `validate`, or has another risk level or permission list;
   * an `extreme` version lacks a public source, a full commit or an open source licence, or uses `credentials` or hooks without being Verified (the official index applies the official rules);
   * the code uses access that the manifest does not declare (`scan_undeclared`), or uses code that the scanner cannot read (`scan_unreadable`);
   * `revoked.yaml` is not signed by the Texzel key, has expired (`revoked_expired`), or is in the old format (`revoked_format`).

`index-check` takes these options. `--path` is the checkout of the index. `--artifacts` is the folder with each package and its `.minisig` file. `--account` is the account of the pull request. `--texzel-key` is the Texzel public key (the base64 line, or the `.pub` file), which checks Verified versions and `revoked.yaml`. Give it twice while the key is rotated. The optional `--base` is a checkout of the index before the pull request, to pin each author's key. `--maintainers` lists the accounts that may use an id with no dots (a one word id, which is reserved for Texzel's own extensions, unlike a reversed name such as `io.github.alice.demo`), and `--only` limits the check to some ids.

## The revocation list

The official list reaches a Texzel server in one of two ways. Both are covered by the Texzel extension key, and both refuse a list that a mirror holds back.

**1. Inside Texzel's signed update list (the official list).** `ext/revoked.yaml` is a target file of the delegated role `extensions-verified`. Nobody and no extra job signs it again. The nightly refresh of the update list (the online timestamp and snapshot) gives it its freshness, so a frozen or replayed list is refused by `tuf.ngclient`. Adding a revocation still needs the Texzel extension key, because the role metadata that lists the file's hash is signed with it.

`tufkeys.fetch_revoked(mirrors, root, cache)` reads it. It returns a `RevokedStatus` and **never raises** for a fault of the network, the update list or the file, so a caller cannot stop an installed extension by mistake.

* `fresh` is True only when a mirror gave a complete valid chain from the shipped root and the list passed the checks below. `entries` are the revoked versions, `confirmed_at` is when the list was last confirmed, and `version` is the list's version.
* When the check fails (the timestamp or snapshot ran out, an older snapshot was replayed, no mirror answers, the list went back to an older `version`, the file is bad) the status is stale: `fresh` is False, `reason` says why in plain words, and `entries` is the last list that was confirmed in `cache`. A revoked version stays revoked, and installed extensions keep running. Only a new install or update waits for a fresh list, and the Extensions page shows `status.notice()` ("Could not confirm the latest list for 12 days. ...").
* `known` is False when no list was ever confirmed on this install. Then an empty `entries` means that nothing is known, not that nothing is revoked, and a new install should wait.
* The list's own `expires` is optional on this path, because the TUF chain supplies the freshness. When it is there it is still obeyed (a list past its `expires` is stale) and capped at 90 days.

**2. The plain index path.** An index checkout holds `revoked.yaml` and a minisign signature `revoked.yaml.minisig`. `index.parse_revoked` and `texzel ext index-check` verify it. Here `expires` is required, because nothing else proves the list is current.

```yaml
version: 7
signed: 2026-12-11T12:00:00Z
expires: 2027-01-10T12:00:00Z
revoked:
  - id: io.github.mallory.notes
    version: 0.4.1
    sha256: 9999999999999999999999999999999999999999999999999999999999999999
    reason: Sends transcripts to a host it does not declare.
    at: 2026-12-05
```

* `version` is a whole number that grows with each list. A caller that passes `min_version` to `index.parse_revoked` refuses a list that goes back. `fetch_revoked` does this itself from its cache.
* `expires` is a UTC date and time (a date alone is refused). `index.new_revoked(entries, version=7, now=now, days=30)` writes the file (`days=None` leaves `expires` out, for the signed update list), and `signing.sign_file` signs it. The dates are inside the signed text, so they cannot be changed.
* **Cap of 90 days.** An `expires` more than 90 days after the signing time is refused with `RevokedTooLong`. The signing time is the `signed` field (`new_revoked` writes it). A list with no `signed` field is measured against the time of the check. The default is 30 days, and `new_revoked` refuses `days` above 90.
* An expired list on the index path is an error that the server shows on the Extensions page ("The list of revoked extensions ran out on ... Extension versions are not checked against it until a maintainer signs a fresh list."). It is never read as an empty list, and never used past its date. `index.parse_revoked` raises `RevokedExpired`, and `texzel ext index-check` reports `revoked_expired`.
* A list in the old format (only `revoked:`, no `version`) is refused with `RevokedOldFormat`, and the check reports `revoked_format`. On the index path a list with no `expires` is refused the same way. There is no fallback on purpose: a list that never expires is the one that a mirror can freeze. To migrate, make the list again with `index.new_revoked` from the same entries and sign it.

## The Texzel key in the signed update list

Texzel's signed update list is a TUF repository. Its `targets.json` delegates one role, `extensions-verified`, whose keys are the minisign keys that sign Verified versions and `revoked.yaml`. Each key is an Ed25519 TUF key with one extra field, `minisign_id`, the 16 character key id that `texzel ext keygen` prints. The role has a threshold of 1.

* `tufkeys.keys_from_targets(targets_json)` returns the keys of the role as minisign public keys. Use it on a `targets.json` that the TUF client has already checked.
* `tufkeys.fetch_keys(mirrors, root, cache)` does the check itself with `tuf.ngclient`: the shipped `root` is the start of trust, the mirrors are tried in order, a list that is expired, signed by the wrong key or older than the one in `cache` is refused with `TufKeysError`, and the keys come back.
* `index.parse_revoked`, `index.verify_artifact` and `texzel ext index-check` take one key or a list of keys. While a key is rotated the role lists both, and the key whose id is in the signature is used.
* To rotate the key, list the new key in a new `targets.json` (and drop the old one when it is no longer needed). If the targets key itself is lost, root replaces it first. Servers learn the new key from the list at their next check.
* `texzel-release delegate-extensions` writes this delegation, and `texzel-release revoke-list` publishes `ext/revoked.yaml` under it (see the texzel-updates README).
