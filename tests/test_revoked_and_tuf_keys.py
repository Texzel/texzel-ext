"""WP-UPD13: `revoked.yaml` expires, and the Texzel extension key is a delegated role of the signed release list (docs/plan-updates.md, section 9.5).

The signed release lists here are real TUF repositories made with python-tuf and test keys made for the run. They have the profile of texzel-updates:
Ed25519 everywhere, consistent snapshots, root, targets, snapshot and timestamp. The client is `tuf.ngclient`, the same as the server and the tray use.
"""

from __future__ import annotations

import copy
import urllib.parse
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from securesystemslib.signer import CryptoSigner, Key
from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import DelegatedRole, Delegations, Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.ngclient import FetcherInterface

from texzel_ext import index as indexlib, indexci, signing, tufkeys

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
FAST = (32768, 8 * 1024 * 1024)
ENTRY = {"id": "io.github.mallory.notes", "version": "0.4.1", "sha256": "9" * 64, "reason": "Sends transcripts to a host it does not declare.", "at": "2026-12-05"}


# ---------------------------------------------------------------- the revocation list


class Maintainer:
    """A test Texzel extension key (minisign format) that can sign lists."""

    def __init__(self, tmp: Path, name: str):
        self.secret, self.pub = tmp / f"{name}.key", tmp / f"{name}.pub"
        self.key_id = signing.keygen(self.secret, self.pub, "", limits=FAST)
        self.line = signing.key_text_for_index(self.pub)

    def signed_list(self, tmp: Path, text: str) -> tuple[str, str]:
        f = tmp / "revoked.yaml"
        f.write_text(text)
        return text, signing.sign_file(f, self.secret, "", "revoked").read_text()


def test_a_fresh_list_passes_and_is_read(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=3, now=NOW))
    listed = indexlib.parse_revoked(text, sig, m.line, now=NOW + timedelta(days=29))
    assert indexlib.revoked_hit(listed, ENTRY["id"], "9" * 64)["reason"].startswith("Sends")


def test_an_expired_list_is_an_error_not_an_empty_list(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=3, now=NOW, days=30))
    with pytest.raises(indexlib.RevokedExpired) as e:
        indexlib.parse_revoked(text, sig, m.line, now=NOW + timedelta(days=30))
    assert "2027-01-10" in str(e.value) and "not checked" in str(e.value)


def test_an_old_list_with_no_expiry_is_refused_with_a_migration_message(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, yaml.safe_dump({"revoked": [ENTRY]}))
    with pytest.raises(indexlib.RevokedOldFormat) as e:
        indexlib.parse_revoked(text, sig, m.line, now=NOW)
    assert "old format" in str(e.value) and "new_revoked" in str(e.value)


def test_a_list_with_a_date_but_no_time_or_a_bad_version_is_refused(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, yaml.safe_dump({"version": 1, "expires": "2027-01-01", "revoked": []}).replace("'2027-01-01'", "2027-01-01"))
    with pytest.raises(indexlib.RevokedError, match="date and time"):
        indexlib.parse_revoked(text, sig, m.line, now=NOW)
    text, sig = m.signed_list(tmp_path, yaml.safe_dump({"version": "one", "expires": "2027-01-01T00:00:00Z", "revoked": []}))
    with pytest.raises(indexlib.RevokedError, match="whole number"):
        indexlib.parse_revoked(text, sig, m.line, now=NOW)


def test_a_list_must_not_go_back_to_an_older_version(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([], version=2, now=NOW))
    assert indexlib.parse_revoked(text, sig, m.line, now=NOW, min_version=2) == []
    with pytest.raises(indexlib.RevokedError, match="went back"):
        indexlib.parse_revoked(text, sig, m.line, now=NOW, min_version=3)


def test_a_list_that_asks_for_more_than_90_days_is_refused(tmp_path):
    m = Maintainer(tmp_path, "t")
    year = "version: 3\nsigned: 2026-12-11T12:00:00Z\nexpires: 2027-12-11T12:00:00Z\nrevoked: []\n"
    text, sig = m.signed_list(tmp_path, year)
    with pytest.raises(indexlib.RevokedTooLong) as e:
        indexlib.parse_revoked(text, sig, m.line, now=NOW)
    assert "90 days" in str(e.value)
    # a list with no `signed` field is measured against the time of the check
    text, sig = m.signed_list(tmp_path, "version: 3\nexpires: 2027-03-13T12:00:00Z\nrevoked: []\n")
    with pytest.raises(indexlib.RevokedTooLong):
        indexlib.parse_revoked(text, sig, m.line, now=NOW)
    # exactly 90 days passes, and so does the default of 30
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=3, now=NOW, days=90))
    assert indexlib.parse_revoked(text, sig, m.line, now=NOW)
    with pytest.raises(ValueError):
        indexlib.new_revoked([ENTRY], version=3, now=NOW, days=91)


def test_the_expiry_is_covered_by_the_signature(tmp_path):
    m = Maintainer(tmp_path, "t")
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=1, now=NOW))
    later = text.replace("2027-01-10", "2037-01-10")
    assert later != text
    with pytest.raises(signing.SignatureError):
        indexlib.parse_revoked(later, sig, m.line, now=NOW)


def _index_with(tmp_path: Path, m: Maintainer, text: str) -> Path:
    root = tmp_path / "index"
    (root / "extensions").mkdir(parents=True)
    f = root / "revoked.yaml"
    f.write_text(text)
    signing.sign_file(f, m.secret, "", "revoked")
    return root


def test_the_index_check_names_an_expired_or_old_list(tmp_path):
    m = Maintainer(tmp_path, "t")
    fresh = _index_with(tmp_path, m, indexlib.new_revoked([ENTRY], version=1, now=NOW))
    assert indexci.check_index(fresh, tmp_path, account="a", texzel_public=m.line, now=NOW + timedelta(days=1)) == []
    expired = indexci.check_index(fresh, tmp_path, account="a", texzel_public=m.line, now=NOW + timedelta(days=31))
    assert [p.code for p in expired] == ["revoked_expired"] and expired[0].path == "revoked.yaml"
    (tmp_path / "old").mkdir()
    old = _index_with(tmp_path / "old", m, yaml.safe_dump({"revoked": [ENTRY]}))
    assert [p.code for p in indexci.check_index(old, tmp_path, account="a", texzel_public=m.line, now=NOW)] == ["revoked_format"]


def test_the_index_check_command_takes_two_keys_and_reports_an_expired_list(tmp_path, capsys):
    from texzel_ext import cli
    old, new = Maintainer(tmp_path, "old"), Maintainer(tmp_path, "new")
    stale = _index_with(tmp_path, new, indexlib.new_revoked([ENTRY], version=1, now=datetime.now(timezone.utc) - timedelta(days=40)))
    argv = ["ext", "index-check", "--path", str(stale), "--artifacts", str(tmp_path), "--account", "a", "--texzel-key", str(old.pub), "--texzel-key", str(new.pub), "--json"]
    assert cli.main(argv) == 1
    assert "revoked_expired" in capsys.readouterr().out


# ---------------------------------------------------------------- a list signed with two keys while one is rotated


def test_two_keys_are_trusted_while_a_key_is_rotated(tmp_path):
    old, new = Maintainer(tmp_path, "old"), Maintainer(tmp_path, "new")
    for m in (old, new):
        text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=1, now=NOW))
        assert indexlib.parse_revoked(text, sig, [old.line, new.line], now=NOW)
    text, sig = old.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=1, now=NOW))
    with pytest.raises(signing.SignatureError, match="another key"):
        indexlib.parse_revoked(text, sig, [new.line], now=NOW)
    with pytest.raises(signing.SignatureError, match="No trusted key"):
        indexlib.parse_revoked(text, sig, [], now=NOW)


# ---------------------------------------------------------------- the signed release list, made with python-tuf


class DirFetcher(FetcherInterface):
    """Reads a repository from a folder. A missing file is a 404, as on a web server."""

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = Path(urllib.parse.unquote(urllib.parse.urlsplit(url).path))
        if not path.is_file():
            raise DownloadHTTPError(f"{url} answered 404", 404)
        yield path.read_bytes()


class Release:
    """A signed release list in a folder. Every method signs with test keys, and `ext` is the Texzel extension key (a minisign key that is also a TUF key)."""

    def __init__(self, path: Path):
        self.meta = path / "metadata"
        self.meta.mkdir(parents=True)
        self.root_signer, self.online = CryptoSigner.generate_ed25519(), CryptoSigner.generate_ed25519()
        self.targets_signer = CryptoSigner.generate_ed25519()
        self.versions = {"root": 0, "targets": 0, "snapshot": 0, "timestamp": 0, tufkeys.ROLE: 0}
        self.snapshot_meta = {}

    @property
    def mirror(self) -> str:
        return self.meta.parent.as_uri()

    def _write(self, role: str, md: Metadata, *signers: CryptoSigner) -> None:
        md.signatures.clear()
        for s in signers:
            md.sign(s, append=True)
        md.to_file(str(self.meta / ("timestamp.json" if role == "timestamp" else f"{md.signed.version}.{role}.json")))

    def root(self, targets_signer: CryptoSigner, *, days: int = 365) -> bytes:
        self.versions["root"] += 1
        root = Root(version=self.versions["root"], expires=datetime.now(timezone.utc) + timedelta(days=days))
        root.add_key(self.root_signer.public_key, "root")
        root.add_key(targets_signer.public_key, "targets")
        root.add_key(self.online.public_key, "snapshot")
        root.add_key(self.online.public_key, "timestamp")
        md = Metadata(root)
        self._write("root", md, self.root_signer)
        return (self.meta / f"{root.version}.root.json").read_bytes()

    def rotate_targets_key(self, new: CryptoSigner) -> None:
        """A new root, signed by the root key, that drops the old targets key and lists the new one."""
        previous = Metadata[Root].from_file(str(self.meta / f"{self.versions['root']}.root.json"))
        md = Metadata[Root].from_dict(copy.deepcopy(previous.to_dict()))
        self.versions["root"] += 1
        md.signed.version = self.versions["root"]
        md.signed.revoke_key(self.targets_signer.public_key.keyid, "targets")
        md.signed.add_key(new.public_key, "targets")
        self._write("root", md, self.root_signer)
        self.targets_signer = new

    def lists(self, ext_keys: list[tuple[str, CryptoSigner]], *, signer: CryptoSigner | None = None, timestamp_days: int = 7) -> None:
        """New targets, snapshot and timestamp. The targets delegate `extensions-verified` to `ext_keys` (a minisign id and the key that signs for it)."""
        keys, roles = {}, DelegatedRole(tufkeys.ROLE, [], 1, True, paths=["ext/*"])
        for minisign_id, ext in ext_keys:
            k = ext.public_key
            keys[k.keyid] = Key.from_dict(k.keyid, {**k.to_dict(), "minisign_id": minisign_id})
            roles.keyids.append(k.keyid)
        self.versions["targets"] += 1
        targets = Targets(version=self.versions["targets"], expires=datetime.now(timezone.utc) + timedelta(days=90), delegations=Delegations(keys, {tufkeys.ROLE: roles}))
        self._write("targets", Metadata(targets), signer or self.targets_signer)
        self.versions["snapshot"] += 1
        snap = Snapshot(version=self.versions["snapshot"], expires=datetime.now(timezone.utc) + timedelta(days=30),
                        meta={"targets.json": MetaFile(version=self.versions["targets"]), **self.snapshot_meta})
        self._write("snapshot", Metadata(snap), self.online)
        self.versions["timestamp"] += 1
        ts = Timestamp(version=self.versions["timestamp"], expires=datetime.now(timezone.utc) + timedelta(days=timestamp_days), snapshot_meta=MetaFile(version=self.versions["snapshot"]))
        self._write("timestamp", Metadata(ts), self.online)


    def revoked(self, text: str, ext: CryptoSigner, *, timestamp_days: int = 7) -> None:
        """Publish `text` as the target `ext/revoked.yaml` of the delegated role, signed by `ext`, then new snapshot and timestamp (the nightly refresh)."""
        data = text.encode()
        info = TargetFile.from_data(tufkeys.REVOKED_TARGET, data)
        stored = self.meta.parent / "targets" / "ext" / f"{info.hashes['sha256']}.revoked.yaml"
        stored.parent.mkdir(parents=True, exist_ok=True)
        stored.write_bytes(data)
        self.versions[tufkeys.ROLE] += 1
        role = Targets(version=self.versions[tufkeys.ROLE], expires=datetime.now(timezone.utc) + timedelta(days=365), targets={tufkeys.REVOKED_TARGET: info})
        self._write(tufkeys.ROLE, Metadata(role), ext)
        self.snapshot_meta = {f"{tufkeys.ROLE}.json": MetaFile(version=self.versions[tufkeys.ROLE])}
        self.refresh(timestamp_days=timestamp_days)

    def refresh(self, *, timestamp_days: int = 7) -> None:
        """Only the online roles again, as the nightly timer does: new snapshot and timestamp over the same targets."""
        self.versions["snapshot"] += 1
        snap = Snapshot(version=self.versions["snapshot"], expires=datetime.now(timezone.utc) + timedelta(days=30),
                        meta={"targets.json": MetaFile(version=self.versions["targets"]), **self.snapshot_meta})
        self._write("snapshot", Metadata(snap), self.online)
        self.versions["timestamp"] += 1
        ts = Timestamp(version=self.versions["timestamp"], expires=datetime.now(timezone.utc) + timedelta(days=timestamp_days), snapshot_meta=MetaFile(version=self.versions["snapshot"]))
        self._write("timestamp", Metadata(ts), self.online)


def ext_key(tmp: Path, name: str) -> tuple[Maintainer, tuple[str, CryptoSigner]]:
    """A test Texzel extension key, and the way the release list names it: its minisign id, and a TUF signer for the same Ed25519 key."""
    m = Maintainer(tmp, name)
    _, private = signing.load_secret(m.secret, "")
    return m, (m.key_id, CryptoSigner(private))


def keys_of(rel: Release, root: bytes, cache: Path) -> list[str]:
    return tufkeys.fetch_keys([rel.mirror], root, cache, fetcher=DirFetcher())


def test_the_extension_key_is_read_from_the_signed_list(tmp_path):
    rel = Release(tmp_path / "repo")
    m, entry = ext_key(tmp_path, "e1")
    root = rel.root(rel.targets_signer)
    rel.lists([entry])
    assert keys_of(rel, root, tmp_path / "cache") == [m.line]
    # the key from the list does what the pinned key did
    text, sig = m.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=1, now=datetime.now(timezone.utc)))
    assert indexlib.parse_revoked(text, sig, keys_of(rel, root, tmp_path / "cache2"))


def test_a_key_rotated_through_root_verifies_with_no_code_change(tmp_path):
    rel = Release(tmp_path / "repo")
    old, old_entry = ext_key(tmp_path, "old")
    new, new_entry = ext_key(tmp_path, "new")
    root, cache = rel.root(rel.targets_signer), tmp_path / "cache"  # `root` is the one root that ships in the install
    rel.lists([old_entry])
    assert keys_of(rel, root, cache) == [old.line]
    old_text, old_sig = old.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=1, now=datetime.now(timezone.utc)))
    assert indexlib.parse_revoked(old_text, old_sig, keys_of(rel, root, cache))

    # The targets key is replaced through root, and the new extension key is delegated by the new targets key. The install still ships the first root.
    rel.rotate_targets_key(CryptoSigner.generate_ed25519())
    rel.lists([new_entry])
    keys = keys_of(rel, root, cache)
    assert keys == [new.line]
    new_text, new_sig = new.signed_list(tmp_path, indexlib.new_revoked([ENTRY], version=2, now=datetime.now(timezone.utc)))
    assert indexlib.parse_revoked(new_text, new_sig, keys)
    with pytest.raises(signing.SignatureError):  # the old key signs nothing any more
        indexlib.parse_revoked(old_text, old_sig, keys)


def test_two_extension_keys_in_the_list_work_while_one_is_replaced(tmp_path):
    rel = Release(tmp_path / "repo")
    old, old_entry = ext_key(tmp_path, "old")
    new, new_entry = ext_key(tmp_path, "new")
    root = rel.root(rel.targets_signer)
    rel.lists([old_entry, new_entry])
    keys = keys_of(rel, root, tmp_path / "cache")
    assert set(keys) == {old.line, new.line}
    for m in (old, new):
        text, sig = m.signed_list(tmp_path, indexlib.new_revoked([], version=1, now=datetime.now(timezone.utc)))
        indexlib.parse_revoked(text, sig, keys)


def test_a_list_signed_by_a_replaced_targets_key_is_refused(tmp_path):
    rel = Release(tmp_path / "repo")
    _, honest = ext_key(tmp_path, "honest")
    mallory, mallory_entry = ext_key(tmp_path, "mallory")
    stolen = rel.targets_signer
    root, cache = rel.root(stolen), tmp_path / "cache"
    rel.lists([honest])
    keys_of(rel, root, cache)
    rel.rotate_targets_key(CryptoSigner.generate_ed25519())
    rel.lists([honest])
    keys_of(rel, root, cache)
    rel.lists([mallory_entry], signer=stolen)  # the thief has the old targets key
    with pytest.raises(tufkeys.TufKeysError) as e:
        keys_of(rel, root, cache)
    assert e.value.rank == 2 and "not signed" in str(e.value)


def test_an_expired_release_list_gives_no_key(tmp_path):
    rel = Release(tmp_path / "repo")
    _, entry = ext_key(tmp_path, "e1")
    root = rel.root(rel.targets_signer)
    rel.lists([entry], timestamp_days=-1)
    with pytest.raises(tufkeys.TufKeysError) as e:
        keys_of(rel, root, tmp_path / "cache")
    assert e.value.rank == 2 and "run out of time" in str(e.value)


def test_a_list_with_no_extension_role_or_a_bad_key_gives_no_key(tmp_path):
    rel = Release(tmp_path / "repo")
    root = rel.root(rel.targets_signer)
    plain = Metadata(Targets(version=1, expires=datetime.now(timezone.utc) + timedelta(days=1)))
    with pytest.raises(tufkeys.TufKeysError, match="no `extensions-verified` role"):
        tufkeys.keys_from_targets(plain)
    _, (_, signer) = ext_key(tmp_path, "e1")
    rel.lists([("not-an-id", signer)])
    with pytest.raises(tufkeys.TufKeysError, match="minisign_id"):
        keys_of(rel, root, tmp_path / "cache")


def test_no_mirror_is_an_error(tmp_path):
    with pytest.raises(tufkeys.TufKeysError, match="No mirror"):
        tufkeys.fetch_keys([], b"{}", tmp_path / "cache")


# ---------------------------------------------------------------- the revocation list as a target of the delegated role


def _published(tmp_path, *, days: int | None = 30, version: int = 1, entries=None):
    """A release list with the extension role and a first revocation list. Returns the release, the shipped root, the extension key and its signer."""
    rel = Release(tmp_path / "repo")
    m, entry = ext_key(tmp_path, "e1")
    root = rel.root(rel.targets_signer)
    rel.lists([entry])
    rel.revoked(indexlib.new_revoked([ENTRY] if entries is None else entries, version=version, now=datetime.now(timezone.utc), days=days), entry[1])
    return rel, root, m, entry[1]


def revoked_of(rel: Release, root: bytes, cache: Path) -> tufkeys.RevokedStatus:
    return tufkeys.fetch_revoked([rel.mirror], root, cache, fetcher=DirFetcher())


def test_a_fresh_list_comes_through_the_signed_update_list_with_no_expiry_of_its_own(tmp_path):
    rel, root, m, ext = _published(tmp_path, days=None)  # no `expires`: TUF supplies the freshness
    status = revoked_of(rel, root, tmp_path / "cache")
    assert status.fresh and status.known and status.version == 1 and status.notice() == ""
    assert indexlib.revoked_hit(status.entries, ENTRY["id"], "9" * 64)["reason"].startswith("Sends")
    # a list with an `expires` is still obeyed: this one has run out, so it is stale and the last good one is kept
    rel.revoked(indexlib.new_revoked([], version=2, now=datetime.now(timezone.utc) - timedelta(days=40), days=30), ext)
    stale = revoked_of(rel, root, tmp_path / "cache")
    assert not stale.fresh and stale.version == 1 and "ran out" in stale.reason and stale.entries == status.entries


def test_a_replayed_older_snapshot_is_refused_and_the_last_list_stays(tmp_path):
    rel, root, m, ext = _published(tmp_path, version=1)
    old_timestamp = (rel.meta / "timestamp.json").read_bytes()
    new = [{**ENTRY, "version": "0.5.0", "sha256": "8" * 64}]
    rel.revoked(indexlib.new_revoked(new, version=2, now=datetime.now(timezone.utc)), ext)
    cache = tmp_path / "cache"
    assert revoked_of(rel, root, cache).version == 2
    # a mirror that holds back the newer lists serves the old timestamp again
    (rel.meta / "timestamp.json").write_bytes(old_timestamp)
    replay = revoked_of(rel, root, cache)
    assert not replay.fresh and "older" in replay.reason
    assert replay.version == 2 and indexlib.revoked_hit(replay.entries, ENTRY["id"], "8" * 64)  # the revocation of version 2 is not forgotten
    assert "Could not confirm the latest list" in replay.notice(datetime.now(timezone.utc) + timedelta(days=3))


def test_a_list_that_goes_back_in_its_own_version_is_refused_even_when_the_chain_is_fresh(tmp_path):
    rel, root, m, ext = _published(tmp_path, version=5)
    cache = tmp_path / "cache"
    assert revoked_of(rel, root, cache).version == 5
    rel.revoked(indexlib.new_revoked([], version=4, now=datetime.now(timezone.utc)), ext)
    status = revoked_of(rel, root, cache)
    assert not status.fresh and status.version == 5 and "went back" in status.reason


def test_an_expired_timestamp_gives_a_stale_status_not_a_crash(tmp_path):
    rel, root, m, ext = _published(tmp_path)
    cache = tmp_path / "cache"
    assert revoked_of(rel, root, cache).fresh
    rel.refresh(timestamp_days=-1)  # the nightly timer stopped, and the last timestamp ran out
    stale = revoked_of(rel, root, cache)
    assert not stale.fresh and stale.known and stale.version == 1
    assert "run out of time" in stale.reason and indexlib.revoked_hit(stale.entries, ENTRY["id"], "9" * 64)
    assert stale.notice(datetime.now(timezone.utc) + timedelta(days=12)).startswith("Could not confirm the latest list for 12 days.")
    # the same on a first run with no cache: nothing known, said plainly, and no exception
    first = revoked_of(rel, root, tmp_path / "other")
    assert not first.fresh and not first.known and first.entries == [] and "yet" in first.notice()
    # a mirror that is not there at all
    gone = tufkeys.fetch_revoked([(tmp_path / "nowhere").as_uri()], root, tmp_path / "third", fetcher=DirFetcher())
    assert not gone.fresh and gone.reason


def test_a_list_of_a_year_is_refused_through_the_signed_update_list_too(tmp_path):
    rel = Release(tmp_path / "repo")
    _, entry = ext_key(tmp_path, "e1")
    root = rel.root(rel.targets_signer)
    rel.lists([entry])
    rel.revoked("version: 1\nsigned: 2026-12-11T12:00:00Z\nexpires: 2027-12-11T12:00:00Z\nrevoked: []\n", entry[1])
    status = revoked_of(rel, root, tmp_path / "cache")
    assert not status.fresh and "more than 90 days" in status.reason and status.entries == []


def test_a_list_signed_by_another_key_than_the_role_is_not_fresh(tmp_path):
    rel = Release(tmp_path / "repo")
    _, entry = ext_key(tmp_path, "e1")
    root = rel.root(rel.targets_signer)
    rel.lists([entry])
    rel.revoked(indexlib.new_revoked([], version=1, now=datetime.now(timezone.utc)), CryptoSigner.generate_ed25519())
    status = revoked_of(rel, root, tmp_path / "cache")
    assert not status.fresh and "not signed" in status.reason
