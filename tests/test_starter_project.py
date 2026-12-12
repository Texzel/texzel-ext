"""A new project has no warning on its first check."""

import pytest
import yaml

from texzel_ext import manifest, template


@pytest.mark.parametrize("kind", ["code", "remote", "no-code"])
def test_a_new_project_has_no_problem_and_no_warning(kind):
    man = yaml.safe_load(template.files("My Extension", kind=kind)["texzel-extension.yaml"])
    assert [(p.code, p.message) for p in manifest.validate(man)] == []


def test_a_project_for_other_events_asks_for_no_data():
    man = yaml.safe_load(template.files("My Extension", events=["task.created"])["texzel-extension.yaml"])
    assert man["permissions"]["data"] == []


def test_an_event_that_is_only_for_the_owner_is_named_in_a_warning():
    man = yaml.safe_load(template.files("My Extension", events=["chat.action.done"])["texzel-extension.yaml"])
    assert any("only for the owner" in p.message for p in manifest.validate(man))
