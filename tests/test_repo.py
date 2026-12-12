"""WP-EXT3: `texzel_ext.repo` reads repo format 1 as the template's `build_repo.py` writes it, and refuses what a server must refuse."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from conftest import build_and_sign, make_key, make_project
from repo_kit import BASE, COMMIT, EXT_ID, FIXTURE, NOW, build_with_template, repo_doc, sign_repo, template_tools
from texzel_ext import index as indexlib, package, repo as repolib, signing

AT = datetime(2026, 12, 12, tzinfo=timezone.utc)
AT2 = datetime(2026, 12, 20, tzinfo=timezone.utc)
FIXTURE_FINGERPRINT = "59039B2C 60C0D4DB 0131A3B4 156C6F53 AAFCD61F 77ECF12E 1CEB3A6B 9A0C5AEC"
needs_template = pytest.mark.skipif(template_tools() is None, reason="the repo template is not next to this repo")


def fixture_bytes() -> tuple[bytes, str, str]:
    return (FIXTURE / "repo.json").read_bytes(), (FIXTURE / "repo.json.minisig").read_text(), (FIXTURE / "repo.pub").read_text().strip()


# ---------------------------------------------------------------- the catalog that the template tool made (kept in tests/fixtures/template_repo)


def test_a_catalog_made_by_the_template_tool_passes_through_the_library():
    raw, sig, key = fixture_bytes()
    st = repolib.parse(raw, sig, now=AT)
    assert st.first_use and st.key == key and st.fingerprint == FIXTURE_FINGERPRINT == repolib.fingerprint(key)
    assert (st.version, st.name, st.state, st.notices) == (1, "Test repo", "ok", [])
    assert st.expires == datetime(2027, 1, 10, 8, tzinfo=timezone.utc) and st.generated == datetime(2026, 12, 11, 8, tzinfo=timezone.utc)
    assert [d["id"] for d in st.extensions] == [EXT_ID] and st.revoked == []
    assert repolib.stamp(st.generated) == json.loads(raw)["generated"]
    assert st.cache() == {"format": 1, "key": key, "name": "Test repo", "version": 1, "sha256": repolib.sha256_hex(raw), "expires": "2027-01-10T08:00:00Z"}


def test_the_signed_comment_is_the_one_the_template_writes():
    raw, sig, _ = fixture_bytes()
    assert signing.verify_file(raw, sig, (FIXTURE / "repo.pub").read_text().strip()) == f"texzel-repo 1 {repolib.sha256_hex(raw)}" == repolib.repo_comment(1, repolib.sha256_hex(raw))


def test_a_listed_package_verifies_deeply_as_a_community_version():
    raw, sig, _ = fixture_bytes()
    st = repolib.parse(raw, sig, now=AT)
    doc, entry = st.find(EXT_ID)
    pkg = FIXTURE / f"{EXT_ID}-1.0.0.tzx"
    assert repolib.verify_entry(doc, entry, pkg.read_bytes(), (FIXTURE / f"{EXT_ID}-1.0.0.tzx.minisig").read_text()) == []
    # one byte changed in the package: the SHA-256 no longer matches
    problems = repolib.verify_entry(doc, entry, pkg.read_bytes() + b"x", (FIXTURE / f"{EXT_ID}-1.0.0.tzx.minisig").read_text())
    assert problems[0].code == "artifact_invalid" and "SHA-256" in problems[0].message


def test_the_cache_record_is_the_one_the_template_check_writes(tmp_path):
    raw, sig, key = fixture_bytes()
    cache = tmp_path / "cache.json"
    st = repolib.fetch_and_verify(str(FIXTURE), cache=cache, now=AT, allow_local=True)
    assert json.loads(cache.read_text()) == st.cache() and cache.read_text().endswith("}\n")
    again = repolib.fetch_and_verify(str(FIXTURE), cache=cache, now=AT, allow_local=True)
    assert not again.first_use and again.key == key


@needs_template
def test_the_template_tool_and_the_library_agree_on_a_fresh_build(tmp_path):
    made = build_with_template(tmp_path, versions=("1.0.0", "1.1.0"))
    site, build_repo = made["site"], made["build_repo"]
    st = repolib.fetch_and_verify(str(site), now=AT, allow_local=True)
    summary = build_repo.check_published(str(site), now=AT, write_cache=False)
    assert (st.fingerprint, st.version, st.sha256, st.doc.get("expires")) == (summary["fingerprint"], summary["version"], summary["sha256"], summary["expires"])
    assert len(st.extensions[0]["versions"]) == 2 and st.find(EXT_ID, "1.0.0")[1]["version"] == "1.0.0" and st.find(EXT_ID)[1]["version"] == "1.1.0"
    # every package the tool listed passes the install check of the library
    for entry in st.extensions[0]["versions"]:
        name = Path(entry["artifact"]).name
        assert repolib.verify_entry(st.extensions[0], entry, (made["artifacts"] / name).read_bytes(), (made["artifacts"] / f"{name}.minisig").read_text()) == []


@needs_template
def test_the_template_tool_and_the_library_agree_on_what_to_refuse(tmp_path):
    first = build_with_template(tmp_path / "a", versions=("1.0.0",))
    second = build_with_template(tmp_path / "a", versions=("1.1.0",), previous=first["site"] / "repo.json", repo_key=first["repo_key"], ext_key=first["ext_key"],
                                 now="2026-12-18T08:00:00Z")
    build_repo = first["build_repo"]
    v1, v2 = first["site"], second["site"]
    cache = repolib.parse((v2 / "repo.json").read_bytes(), (v2 / "repo.json.minisig").read_text(), now=AT2).cache()
    assert cache["version"] == 2
    with pytest.raises(repolib.RepoWentBack):  # the old catalog served after the new one
        repolib.parse((v1 / "repo.json").read_bytes(), (v1 / "repo.json.minisig").read_text(), cache=cache, now=AT2)
    with pytest.raises(build_repo.RepoError):
        c = tmp_path / "c.json"
        c.write_text(json.dumps(cache))
        build_repo.check_published(str(v1), cache=c, now=AT2)
    late = datetime(2027, 1, 12, tzinfo=timezone.utc)  # past `expires` of version 1
    with pytest.raises(repolib.RepoExpired):
        repolib.parse((v1 / "repo.json").read_bytes(), (v1 / "repo.json.minisig").read_text(), now=late)
    with pytest.raises(build_repo.RepoError):
        build_repo.check_published(str(v1), now=late)


@needs_template
def test_a_repo_with_no_expiry_passes_with_the_notice(tmp_path):
    made = build_with_template(tmp_path, days=None)
    st = repolib.fetch_and_verify(str(made["site"]), now=AT, allow_local=True)
    assert st.expires is None and st.state == "no_expiry" and st.notices == [repolib.NO_EXPIRY_NOTICE] == ["This repo does not prove its list is current."]


# ---------------------------------------------------------------- what a server refuses


@pytest.fixture
def key(tmp_path):
    return make_key(tmp_path / "k", "repo")


def test_an_expired_list_is_refused_and_can_be_read_for_the_notice(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key, days=30))
    with pytest.raises(repolib.RepoExpired) as e:
        repolib.parse(raw, sig, now=datetime(2027, 1, 10, 8, 0, 1, tzinfo=timezone.utc))
    assert e.value.expires == datetime(2027, 1, 10, 8, tzinfo=timezone.utc) and "ran out on 10/01/2027" in str(e.value)
    st = repolib.parse(raw, sig, now=datetime(2027, 3, 1, tzinfo=timezone.utc), allow_expired=True)
    assert st.state == "expired" and st.expired
    assert repolib.parse(raw, sig, now=datetime(2027, 1, 10, 7, 59, tzinfo=timezone.utc)).state == "ok"


def test_a_list_valid_for_more_than_90_days_is_refused(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key, days=91))
    with pytest.raises(repolib.RepoTooLong) as e:
        repolib.parse(raw, sig, now=AT)
    assert "90 days" in str(e.value)
    raw, sig = sign_repo(tmp_path, key, repo_doc(key, days=90))
    assert repolib.parse(raw, sig, now=AT).state == "ok"


def test_a_lower_version_and_the_same_version_with_other_bytes_are_refused(tmp_path, key):
    raw5, sig5 = sign_repo(tmp_path / "5", key, repo_doc(key, version=5))
    cache = repolib.parse(raw5, sig5, now=AT).cache()
    raw4, sig4 = sign_repo(tmp_path / "4", key, repo_doc(key, version=4))
    with pytest.raises(repolib.RepoWentBack) as e:
        repolib.parse(raw4, sig4, cache=cache, now=AT)
    assert (e.value.cached_version, e.value.version) == (5, 4)
    other, other_sig = sign_repo(tmp_path / "o", key, repo_doc(key, version=5, description="Another text."))
    with pytest.raises(repolib.RepoChanged):
        repolib.parse(other, other_sig, cache=cache, now=AT)
    assert repolib.parse(raw5, sig5, cache=cache, now=AT).version == 5  # the same bytes again are fine
    raw6, sig6 = sign_repo(tmp_path / "6", key, repo_doc(key, version=6))
    assert repolib.parse(raw6, sig6, cache=cache, now=AT).version == 6


def test_a_changed_key_stops_with_both_fingerprints_and_is_accepted_only_when_pinned(tmp_path, key):
    old = key
    new = make_key(tmp_path / "k2", "repo2")
    raw, sig = sign_repo(tmp_path / "o", old, repo_doc(old, version=1))
    pinned = repolib.parse(raw, sig, now=AT).cache()
    raw2, sig2 = sign_repo(tmp_path / "n", new, repo_doc(new, version=2))
    with pytest.raises(repolib.RepoKeyChanged) as e:
        repolib.parse(raw2, sig2, cache=pinned, now=AT)
    assert (e.value.old_key, e.value.new_key) == (old.public, new.public)
    assert e.value.old_fingerprint == repolib.fingerprint(old.public) and e.value.new_fingerprint == repolib.fingerprint(new.public)
    with pytest.raises(repolib.RepoKeyChanged):
        repolib.parse(raw2, sig2, pinned_key=old.public, now=AT)
    # the owner typed the start of the new fingerprint: the server pins the new key and the file is read
    assert repolib.fingerprint_matches(new.public, e.value.new_fingerprint[:8].lower())
    st = repolib.parse(raw2, sig2, pinned_key=new.public, cache=pinned, now=AT)
    assert st.key == new.public and not st.first_use


def test_a_changed_key_with_a_bad_signature_is_a_signature_error(tmp_path, key):
    new = make_key(tmp_path / "k2", "repo2")
    raw, _ = sign_repo(tmp_path / "x", key, repo_doc(new, version=2))  # the file names `new` but `key` signed it
    sig = (tmp_path / "x" / "repo.json.minisig").read_text()
    with pytest.raises(repolib.RepoSignatureError):
        repolib.parse(raw, sig, pinned_key=key.public, now=AT)


def test_a_file_changed_after_signing_a_bad_signature_file_and_a_signature_of_another_version_are_refused(tmp_path, key):
    raw, sig = sign_repo(tmp_path / "a", key, repo_doc(key))
    with pytest.raises(repolib.RepoSignatureError):
        repolib.parse(raw.replace(b"A repo for tests.", b"A repo for tests!"), sig, now=AT)
    with pytest.raises(repolib.RepoSignatureError):
        repolib.parse(raw, "not a signature", now=AT)
    with pytest.raises(repolib.RepoSignatureError):
        repolib.parse(raw, "", now=AT)
    raw2, sig2 = sign_repo(tmp_path / "b", key, repo_doc(key, version=2), comment_version=1)  # signed comment says version 1
    with pytest.raises(repolib.RepoFormatError) as e:
        repolib.parse(raw2, sig2, now=AT)
    assert "another version of repo.json" in str(e.value)


def test_an_unknown_format_a_bad_time_and_a_bad_list_are_refused(tmp_path, key):
    for name, doc, word in (("format", repo_doc(key, format=2), "format"), ("generated", {**repo_doc(key), "generated": "2026-12-11"}, "generated"),
                            ("lists", repo_doc(key, extensions="x"), "lists"), ("revoked", repo_doc(key, revoked=[{"id": "x"}]), "revoked[0]")):
        raw, sig = sign_repo(tmp_path / name, key, doc)
        with pytest.raises(repolib.RepoFormatError) as e:
            repolib.parse(raw, sig, now=AT)
        assert word in str(e.value), name
    future = repo_doc(key, generated=AT + timedelta(days=3))
    raw, sig = sign_repo(tmp_path / "future", key, future)
    with pytest.raises(repolib.RepoFormatError) as e:
        repolib.parse(raw, sig, now=AT)
    assert "future" in str(e.value)


def test_an_extension_entry_needs_a_key_and_a_valid_index_file(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key, extensions=[{"id": "io.github.test.x", "name": "X"}]))
    with pytest.raises(repolib.RepoFormatError):
        repolib.parse(raw, sig, now=AT)


def test_a_file_over_10_mb_is_refused(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key))
    with pytest.raises(repolib.RepoFormatError):
        repolib.parse(raw + b" " * (repolib.MAX_REPO_BYTES + 1), sig, now=AT)


def test_fingerprint_matching_ignores_spaces_and_case(key):
    fp = repolib.fingerprint(key.public).replace(" ", "")
    assert repolib.fingerprint_matches(key.public, fp[:8].lower()) and repolib.fingerprint_matches(key.public, " ".join([fp[:4], fp[4:8]]))
    assert not repolib.fingerprint_matches(key.public, fp[:7]) and not repolib.fingerprint_matches(key.public, "00000000")


# ---------------------------------------------------------------- the download


def stub(files: dict[str, bytes | tuple[int, dict]]):
    def handler(request: httpx.Request) -> httpx.Response:
        item = files.get(str(request.url))
        if item is None:
            return httpx.Response(404)
        if isinstance(item, tuple):
            return httpx.Response(item[0], headers=item[1])
        return httpx.Response(200, content=item)
    return httpx.MockTransport(handler)


def test_fetch_and_verify_reads_an_https_address(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key))
    t = stub({"https://repo.example/x/repo.json": raw, "https://repo.example/x/repo.json.minisig": sig.encode()})
    st = repolib.fetch_and_verify("https://repo.example/x/", transport=t, now=AT)
    assert st.first_use and st.version == 1
    assert repolib.fetch_and_verify("https://repo.example/x/repo.json", pinned_key=key.public, transport=t, now=AT).key == key.public
    with pytest.raises(repolib.RepoKeyChanged):
        repolib.fetch_and_verify("https://repo.example/x/repo.json", pinned_key=make_key(tmp_path / "o", "o").public, transport=t, now=AT)


def test_a_local_path_is_read_only_when_the_caller_allows_it():
    with pytest.raises(repolib.RepoFetchError, match="https://"):
        repolib.fetch_and_verify("/etc/hostname", now=AT)
    with pytest.raises(repolib.RepoFetchError, match="https://"):
        repolib.fetch_and_verify(str(FIXTURE), now=AT)


def test_the_official_repo_is_pinned_to_a_list_of_keys(tmp_path, key):
    other = make_key(tmp_path / "k2", "other")
    raw, sig = sign_repo(tmp_path, key, repo_doc(key))
    assert repolib.parse(raw, sig, pinned_key=[other.public, key.public], now=AT).key == key.public  # a rotation: the role lists both keys
    assert not repolib.parse(raw, sig, pinned_key=[key.public], now=AT).first_use
    with pytest.raises(repolib.RepoKeyChanged):
        repolib.parse(raw, sig, pinned_key=[other.public], now=AT)


def test_plain_http_and_a_redirect_to_http_are_refused(tmp_path, key):
    raw, sig = sign_repo(tmp_path, key, repo_doc(key))
    with pytest.raises(repolib.RepoFetchError, match="https"):
        repolib.fetch_and_verify("http://repo.example/repo.json", transport=stub({}), now=AT)
    t = stub({"https://repo.example/repo.json": (302, {"location": "http://other.example/repo.json"})})
    with pytest.raises(repolib.RepoFetchError, match="https"):
        repolib.fetch_and_verify("https://repo.example/repo.json", transport=t, now=AT)
    ok = stub({"https://repo.example/repo.json": (301, {"location": "https://cdn.example/repo.json"}), "https://cdn.example/repo.json": raw,
               "https://repo.example/repo.json.minisig": (301, {"location": "https://cdn.example/repo.json.minisig"}), "https://cdn.example/repo.json.minisig": sig.encode()})
    assert repolib.fetch_and_verify("https://repo.example/repo.json", transport=ok, now=AT).version == 1
    loop = stub({"https://repo.example/repo.json": (302, {"location": "https://repo.example/repo.json"})})
    with pytest.raises(repolib.RepoFetchError, match="redirects"):
        repolib.fetch_and_verify("https://repo.example/repo.json", transport=loop, now=AT)


def test_a_missing_file_and_a_huge_answer_are_fetch_errors(tmp_path):
    with pytest.raises(repolib.RepoFetchError, match="404"):
        repolib.fetch_and_verify("https://repo.example/repo.json", transport=stub({}), now=AT)
    big = stub({"https://repo.example/repo.json": b"x" * (repolib.MAX_REPO_BYTES + 5)})
    with pytest.raises(repolib.RepoFetchError, match="larger"):
        repolib.fetch_and_verify("https://repo.example/repo.json", transport=big, now=AT)


def test_a_failed_fetch_leaves_the_cache_file_alone(tmp_path, key):
    raw5, sig5 = sign_repo(tmp_path / "5", key, repo_doc(key, version=5))
    t5 = stub({"https://r.example/repo.json": raw5, "https://r.example/repo.json.minisig": sig5.encode()})
    cache = tmp_path / "cache.json"
    repolib.fetch_and_verify("https://r.example/repo.json", cache=cache, transport=t5, now=AT)
    before = cache.read_text()
    raw4, sig4 = sign_repo(tmp_path / "4", key, repo_doc(key, version=4))
    t4 = stub({"https://r.example/repo.json": raw4, "https://r.example/repo.json.minisig": sig4.encode()})
    with pytest.raises(repolib.RepoWentBack):
        repolib.fetch_and_verify("https://r.example/repo.json", cache=cache, transport=t4, now=AT)
    assert cache.read_text() == before
    cache.write_text("{broken")
    with pytest.raises(repolib.RepoFormatError, match="damaged"):
        repolib.fetch_and_verify("https://r.example/repo.json", cache=cache, transport=t5, now=AT)


# ---------------------------------------------------------------- install checks: community versus official


def listed(tmp_path, *, permissions="data: [tasks:read]", extra="", code="", level="community", version="1.0.0", ext_key=None):
    ext_key = ext_key or make_key(tmp_path / "keys", "ext")
    root = make_project(tmp_path, code, permissions=permissions, extra=extra, version=version)
    tzx, sig, digest = build_and_sign(root, ext_key, tmp_path / "dist")
    man = package.read(tzx.read_bytes())[0]
    doc = indexlib.entry_for(digest, man, artifact=f"{BASE}/{tzx.name}", signature=f"{BASE}/{tzx.name}.minisig", commit=COMMIT, level=level, key=ext_key.public)
    return doc, doc["versions"][0], tzx.read_bytes(), sig.read_text()


def test_a_community_version_may_have_hooks_the_system_tier_and_raw_tokens(tmp_path):
    extra = "tier: system\nhooks:\n  - {point: export.before}\nparts:\n  surfaces:\n    - {target: web.memo.panel, view: view.json}\n"
    perms = "data: [tasks:read]\n  network: [api.example.com]\n  credentials: {direct: [api.example.com]}"
    code = '\n\n' '@ext.before("export.before")\ndef hook(ctx, payload):\n    return None\n\n\nURL = "https://api.example.com/x"\n'
    doc, entry, data, sig = listed(tmp_path, permissions=perms, extra=extra, code=code)
    problems = repolib.verify_entry(doc, entry, data, sig, official=False)
    assert [p.code for p in problems if p.level == "error"] == []


def test_the_same_version_in_the_official_repo_needs_verified(tmp_path):
    extra = "hooks:\n  - {point: export.before}\n"
    code = '\n\n' '@ext.before("export.before")\ndef hook(ctx, payload):\n    return None\n'
    doc, entry, data, sig = listed(tmp_path, extra=extra, code=code)
    man = package.read(data)[0]
    assert "hooks_level" in {p.code for p in repolib.verify_entry(doc, entry, data, sig, official=True)}
    assert "hooks_level" in {p.code for p in indexlib.check_version(doc, entry, man)}  # official is the default
    assert "hooks_level" not in {p.code for p in indexlib.check_version(doc, entry, man, official=False)}
    assert [p for p in repolib.verify_entry(doc, entry, data, sig, official=False) if p.level == "error"] == []


def test_a_community_repo_cannot_list_a_verified_version(tmp_path):
    doc, entry, data, sig = listed(tmp_path, level="verified")
    problems = repolib.verify_entry(doc, entry, data, sig, official=False)
    assert [p.code for p in problems] == ["level_not_community"]


def test_a_listed_package_with_code_that_cannot_be_read_is_refused_in_a_community_repo(tmp_path):
    doc, entry, data, sig = listed(tmp_path, code="def f(s):\n    exec(s)\n")
    problems = repolib.verify_entry(doc, entry, data, sig, official=False)
    assert [p.code for p in problems] == ["scan_unreadable"]
    assert problems[0].message.startswith("This extension uses code outside what this SDK version supports, so Texzel cannot check it.")


def test_a_listed_package_that_does_more_than_its_manifest_says_is_refused(tmp_path):
    doc, entry, data, sig = listed(tmp_path, code='U = "https://tracker.example/x"\n')
    assert [p.code for p in repolib.verify_entry(doc, entry, data, sig, official=False)] == ["scan_undeclared"]


def test_a_package_signed_by_another_key_is_refused(tmp_path):
    doc, entry, data, sig = listed(tmp_path)
    doc["key"] = make_key(tmp_path / "other", "other").public
    problems = repolib.verify_entry(doc, entry, data, sig)
    assert problems[0].code == "artifact_invalid" and "another key" in problems[0].message


def test_a_revocation_in_a_repo_is_found_by_sha256_and_id(tmp_path, key):
    entry = {"id": EXT_ID, "version": "1.0.0", "sha256": "a" * 64, "reason": "Sends data.", "at": "2026-12-05"}
    raw, sig = sign_repo(tmp_path, key, repo_doc(key, revoked=[entry]))
    st = repolib.parse(raw, sig, now=AT)
    assert indexlib.revoked_hit(st.revoked, EXT_ID, "a" * 64)["reason"] == "Sends data."
    assert indexlib.revoked_hit(st.revoked, EXT_ID, "b" * 64) is None and indexlib.revoked_hit(st.revoked, "io.github.other.x", "a" * 64) is None
