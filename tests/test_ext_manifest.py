"""WP-N4 step 1: the manifest, its schema, the risk level and the validator (build contract A1 to A7, P1 to P3)."""

import copy
import json
from pathlib import Path

import pytest
import yaml

from texzel_ext import manifest as mf, risk


BASE = {"schema": 1, "id": "io.github.alice.tinytodo", "name": "Tiny Todo", "version": "1.0.0", "summary": "Sends tasks.", "kind": "code", "texzel": ">=0.2",
        "author": {"name": "Alice"}, "entry": "tinytodo:ext", "permissions": {"data": ["tasks:read"], "network": ["api.tinytodo.example"]}}


def m(**kw):
    d = copy.deepcopy(BASE)
    for k, v in kw.items():
        d[k] = v
    return d


def codes(manifest):
    return [(p.code, p.path) for p in mf.validate(manifest) if p.level == "error"]


def test_the_base_manifest_is_valid_and_safe():
    assert codes(BASE) == []
    assert risk.level(BASE) == "safe"


# ---- the risk level, one manifest for each row of the risk table
ROWS = {
    "recordings:read": ({"permissions": {"data": ["recordings:read"]}}, "safe"),
    "tasks:write": ({"permissions": {"data": ["tasks:write"]}}, "safe"),
    "unconfirmed_tasks": ({"permissions": {"data": [], "unconfirmed_tasks": True}}, "safe"),
    "network": ({"permissions": {"data": [], "network": ["api.example.com"]}}, "safe"),
    "recordings:write": ({"permissions": {"data": ["recordings:write"]}}, "moderate"),
    "transcript:read": ({"permissions": {"data": ["transcript:read"]}}, "moderate"),
    "audio:read": ({"permissions": {"data": ["audio:read"]}}, "moderate"),
    "instruction:read": ({"permissions": {"data": ["instruction:read"]}}, "moderate"),
    "network:settings": ({"permissions": {"data": [], "network": ["{settings.server}"]}, "settings": {"server": {"type": "string", "title": "Server", "format": "url"}}}, "moderate"),
    "background": ({"permissions": {"data": [], "background": True}}, "moderate"),
    "hooks": ({"hooks": [{"point": "export.before"}]}, "moderate"),
    "network_any": ({"permissions": {"data": [], "network_any": True}, "source": "https://github.com/a/b", "licence": "MIT"}, "extreme"),
    "credentials.direct": ({"permissions": {"data": [], "network": ["api.example.com"], "credentials": {"direct": ["api.example.com"]}}, "source": "https://github.com/a/b", "licence": "MIT"}, "extreme"),
    "limits": ({"permissions": {"data": [], "limits": {"memory_mb": 512}}, "source": "https://github.com/a/b", "licence": "MIT"}, "extreme"),
}


@pytest.mark.parametrize("name", sorted(ROWS))
def test_each_permission_row_gives_its_level(name):
    patch, want = ROWS[name]
    man = m(**patch)
    assert risk.level(man) == want
    assert [p for p in codes(man)] == [], codes(man)


def test_the_table_the_schema_and_the_code_agree():
    table = risk.table()
    assert set(ROWS) <= set(table)


def test_a_mix_gives_the_highest_level_and_adding_never_lowers():
    man = m(permissions={"data": ["tasks:read", "transcript:read"], "network": ["api.example.com"]})
    assert risk.level(man) == "moderate"
    lv = "safe"
    perms = {"data": []}
    for scope in ["tasks:read", "audio:read", "tasks:write", "recordings:read"]:
        perms = {"data": perms["data"] + [scope]}
        now = risk.level(m(permissions=perms))
        assert risk.compare(now, lv) >= 0
        lv = now


def test_remote_is_at_least_moderate_and_a_no_code_extension_with_no_scope_is_safe():
    remote = m(kind="remote", url="https://hooks.example.com/t", permissions={"data": []})
    del remote["entry"]
    assert risk.level(remote) == "moderate"
    nocode = {**BASE, "kind": "no-code", "contents": {"templates": ["t.md"]}, "permissions": {"data": []}}
    del nocode["entry"]
    assert risk.level(nocode) == "safe"


def test_an_unknown_permission_fails_validation():
    assert ("schema", "/permissions/data/0") in codes(m(permissions={"data": ["everything:read"]}))


# ---- the validator codes
def test_risk_field_is_refused():
    assert ("risk_set", "/risk") in codes(m(risk="safe"))


def test_extreme_needs_source_and_an_open_licence():
    man = m(permissions={"data": [], "network_any": True})
    got = codes(man)
    assert ("extreme_source", "/source") in got and ("extreme_source", "/licence") in got
    assert ("extreme_source", "/licence") in codes(m(permissions={"data": [], "network_any": True}, source="https://github.com/a/b", licence="Proprietary"))


def test_credentials_host_must_be_in_network():
    man = m(permissions={"data": [], "network": ["a.example.com"], "credentials": {"direct": ["b.example.com"]}}, source="https://github.com/a/b", licence="MIT")
    assert ("credentials_host", "/permissions/credentials/direct/0") in codes(man)


def test_inject_host_and_kind_fields_and_connector_scopes():
    auth = {"type": "api_key", "inject": {"host": "other.example.com", "header": "Authorization", "format": "Bearer {secret}"}}
    assert ("inject_host", "/auth/inject/host") in codes(m(auth=auth))
    remote = m(kind="remote", url="https://h.example.com/t", auth={"type": "none"})
    del remote["entry"]
    assert ("kind_field", "/auth") in codes(remote)
    assert ("kind_field", "/permissions/network") in codes(remote)
    assert ("connector_scopes", "/permissions/data") in codes(m(connector={"does": "Tasks both ways", "sync": ["tasks"]}))


def test_a_settings_host_needs_a_url_setting_and_the_budget_has_a_cap():
    assert ("network_setting", "/permissions/network/0") in codes(m(permissions={"data": [], "network": ["{settings.server}"]}))
    assert ("budget_point", "/hooks/0/budget_ms") in codes(m(hooks=[{"point": "export.before", "budget_ms": 20000}]))
    assert not [c for c in codes(m(hooks=[{"point": "transcript.before_store", "budget_ms": 20000}])) if c[0] == "budget_point"]


def test_the_action_sample_must_match_its_output():
    act = {"id": "a", "label": "Do it", "effect": "internal", "output": {"type": "object", "required": ["id"]}, "sample": {}}
    assert ("action_schema", "/actions/0/sample") in codes(m(actions=[act]))


def test_server_too_old():
    p = mf.check_server(m(texzel=">=99"), "0.2.0")
    assert p and p.code == "server_too_old"
    assert mf.check_server(m(texzel=">=0.2"), "0.2.0") is None


def test_hooks_give_a_warning_not_an_error():
    ps = mf.validate(m(hooks=[{"point": "export.before"}]))
    assert [p.code for p in ps if p.level == "warning"] == ["hook_level"]
    assert mf.report(ps)["ok"] is True


def test_the_hook_warning_says_what_the_server_does_and_promises_no_risk_screen():
    (p,) = [p for p in mf.validate(m(hooks=[{"point": "export.before"}])) if p.code == "hook_level"]
    assert "risk screen" not in p.message
    assert "installs the extension with its hooks off" in p.message and "only a Verified version runs hooks" in p.message


def test_the_system_tier_warning_says_what_the_server_does_and_promises_no_risk_screen():
    (p,) = [p for p in mf.validate(m(tier="system")) if p.code == "tier_level"]
    assert "risk screen" not in p.message
    assert "installs it" in p.message and "one more line on the permission screen" in p.message


def test_schema_one_stays_valid():
    assert codes(json.loads(json.dumps(BASE))) == []
    assert mf.schema()["properties"]["schema"]["const"] == 1


def test_updates_that_grow_need_a_new_yes():
    old = m(permissions={"data": ["tasks:read"], "network": ["a.example.com"]})
    assert not risk.grows(old, m(permissions={"data": ["tasks:read"], "network": ["a.example.com"]}))
    assert not risk.grows(old, m(permissions={"data": [], "network": ["a.example.com"]}))
    assert risk.grows(old, m(permissions={"data": ["tasks:read", "recordings:read"], "network": ["a.example.com"]}))
    assert risk.grows(old, m(permissions={"data": ["tasks:read", "transcript:read"], "network": ["a.example.com"]}))
    assert not risk.grows(m(permissions={"data": ["transcript:read", "tasks:read"]}), m(permissions={"data": ["tasks:read"]}))
