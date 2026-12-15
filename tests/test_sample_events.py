"""0.8.1: a sample event holds the fields that the server sends, and no other field."""

import json
from pathlib import Path

import pytest

from texzel_ext import fixtures

SCHEMA = json.loads((Path(fixtures.__file__).parent / "schemas" / "events.schema.json").read_text())["$defs"]
SAMPLES = [(typ, name) for typ in fixtures.types() for name in fixtures.names(typ)]


@pytest.mark.parametrize("typ,name", SAMPLES)
def test_a_sample_has_no_field_that_the_schema_of_its_event_does_not_name(typ, name):
    extra = set(fixtures.load(typ, name)["payload"]) - set(SCHEMA[typ].get("properties", {}))
    assert not extra, f"{typ} sample {name} has fields that the server does not send: {sorted(extra)}"


def test_the_alias_that_the_server_proposes_in_the_sample_is_sam():
    assert fixtures.load("person.alias_proposed")["payload"]["alias"] == "sam"


def test_the_call_with_priya_samples_have_the_fields_of_the_default_sample_only():
    for typ in ("recording.processed", "task.confirmed"):
        assert set(fixtures.load(typ, "call-with-priya")["payload"]) == set(fixtures.load(typ)["payload"]), typ
