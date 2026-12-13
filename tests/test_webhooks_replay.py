"""Replay of an incoming webhook message: the key that the server remembers is made from the computed MAC, never from the spelling of the signature that the sender wrote."""

import pytest
from test_webhooks import NOW, SECRET, SPECS, check, harness, send

from texzel_ext import webhooks as wh

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def respelled(name, s):
    """The same signed message with the signature written another way: upper case hex, or a base64 text with other bits in the unused part of its last character."""
    h = {k.lower(): v for k, v in s.headers.items()}
    if name == "hmac":
        h["x-signature"] = h["x-signature"].upper()
    elif name == "slack":
        h["x-slack-signature"] = "v0=" + h["x-slack-signature"][3:].upper()
    elif name == "github":
        h["x-hub-signature-256"] = "sha256=" + h["x-hub-signature-256"][7:].upper()
        h["x-github-delivery"] = "another-delivery-id"
    else:  # 32 bytes are 43 characters and "=". The last character holds 4 bits, so 3 other characters give the same bytes
        text = h["x-sig"][3:]
        i = ALPHABET.index(text[-2])
        other = next(c for c in ALPHABET if c != text[-2] and ALPHABET.index(c) >> 2 == i >> 2)
        h["x-sig"] = "v1=" + text[:-2] + other + "="
    return h


@pytest.mark.parametrize("name", ["hmac", "hmac_b64", "slack", "github"])
def test_a_signature_in_another_spelling_is_the_same_message_for_the_replay_check(name):
    spec = SPECS[name]
    s = send(spec)
    first = check(spec, s)
    again = wh.check(spec, SECRET, method="POST", headers=respelled(name, s), body=s.body, query=s.query, now=NOW)
    assert first.ok and again.ok  # still a right signature
    sig_a = {k for k in first.keys if not k.startswith("id:")}
    sig_b = {k for k in again.keys if not k.startswith("id:")}
    assert sig_a and sig_a == sig_b, name  # one signature key, whatever the text
    if name != "github":
        assert first.delivery_id == again.delivery_id  # the fallback id comes from the same value


@pytest.mark.parametrize("name", ["hmac", "slack", "github"])
def test_the_harness_gives_a_respelled_signature_to_the_handler_once(name):
    seen = []
    h = harness(name, seen)
    s = h.fake_sender("booking").sign(b'{"a":1}')
    assert h.webhook("booking", message=s).handled
    again = h.webhook("booking", message=wh.Signed(respelled(name, s), s.body))
    assert again.duplicate and not again.handled and len(seen) == 1


def test_graph_has_no_replay_key_and_keeps_its_delivery_id():
    spec = SPECS["graph"]
    a, b = check(spec, send(spec)), check(spec, send(spec))
    assert a.ok and a.keys == () and b.keys == ()  # the secret in the body is the proof: a replay check adds nothing, and two real notifications may be the same
    assert a.delivery_id and a.delivery_id == b.delivery_id


def test_the_harness_takes_two_graph_messages_with_the_same_body_both_times():
    seen = []
    h = harness("graph", seen)
    s = h.fake_sender("booking").sign({"value": [{"n": 1}]})
    assert h.webhook("booking", message=s).handled and h.webhook("booking", message=s).handled and len(seen) == 2
