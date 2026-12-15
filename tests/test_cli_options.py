"""0.8.1: an option that is parsed and then ignored is removed, or it works. `dev` says why it cannot run a remote project."""

import json
import sys
import types

import pytest

from texzel_ext import cli


@pytest.mark.parametrize("argv", [
    ["ext", "dev", "--server", "https://tz.example"],
    ["ext", "dev", "--token", "tzx_1"],
    ["ext", "dev", "--url", "https://tz.example"],
    ["ext", "fire", "recording.processed", "--v", "2"],
    ["ext", "verify", "x.tzx", "--index"],
])
def test_an_option_that_did_nothing_is_a_command_error(argv, capsys):
    assert cli.main(argv) == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_dev_says_that_it_runs_code_extensions_only(tmp_path, capsys):
    dest = tmp_path / "remote"
    assert cli.main(["ext", "new", "demo", "--kind", "remote", "--dir", str(dest), "--id", "io.github.alice.demo"]) == 0
    capsys.readouterr()
    assert cli.main(["ext", "dev", "--path", str(dest)]) == 1
    assert capsys.readouterr().out.strip() == "texzel ext dev works for code extensions only."


def test_logs_follow_prints_the_new_lines_until_ctrl_c(tmp_path, monkeypatch, capsys):
    log = tmp_path / ".texzel-dev" / "logs.jsonl"
    log.parent.mkdir()
    log.write_text(json.dumps({"level": "info", "text": "first"}) + "\n")
    turns = []

    def sleep(_seconds):
        turns.append(1)
        if len(turns) == 1:
            with log.open("a") as f:
                f.write(json.dumps({"level": "warning", "text": "second"}) + "\n")
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", sleep)
    assert cli.main(["ext", "logs", "--follow", "--path", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == ["info first", "warning second"]


def test_logs_follow_with_json_prints_one_object_for_each_line(tmp_path, monkeypatch, capsys):
    log = tmp_path / ".texzel-dev" / "logs.jsonl"
    log.parent.mkdir()
    log.write_text(json.dumps({"level": "info", "text": "first"}) + "\n")

    def sleep(_seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", sleep)
    assert cli.main(["ext", "logs", "--follow", "--json", "--path", str(tmp_path)]) == 0
    assert [json.loads(x) for x in capsys.readouterr().out.splitlines()] == [{"level": "info", "text": "first"}]


def test_logs_without_follow_prints_the_lines_once(tmp_path, capsys):
    log = tmp_path / ".texzel-dev" / "logs.jsonl"
    log.parent.mkdir()
    log.write_text(json.dumps({"level": "info", "text": "only"}) + "\n")
    assert cli.main(["ext", "logs", "--path", str(tmp_path)]) == 0
    assert capsys.readouterr().out.splitlines() == ["info only"]


def test_schema_workflow_prints_the_schema_of_the_server_package(monkeypatch, capsys):
    package = types.ModuleType("texzel_server")
    wfschema = types.ModuleType("texzel_server.wfschema")
    wfschema.workflow = lambda: {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Workflow"}
    package.wfschema = wfschema
    monkeypatch.setitem(sys.modules, "texzel_server", package)
    monkeypatch.setitem(sys.modules, "texzel_server.wfschema", wfschema)
    assert cli.main(["ext", "schema", "workflow"]) == 0
    assert json.loads(capsys.readouterr().out) == {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Workflow"}


def test_push_is_not_a_command_because_the_server_has_no_route_for_it(capsys):
    assert cli.main(["ext", "push", "x.tzx", "--server", "https://tz.example"]) == 2
    assert "invalid choice" in capsys.readouterr().err
