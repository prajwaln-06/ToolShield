"""Packaging tests, not live-Claude acceptance."""
import argparse
import json
from pathlib import Path
import subprocess

import pytest

from demo.sidebyside import interactive as demo


def test_interactive_flags_preserve_confinement(tmp_path):
    direct = demo.flags(tmp_path, "chosen-model", False)
    protected = demo.flags(tmp_path, "chosen-model", True)
    assert "--print" not in direct
    assert direct[direct.index("--tools") + 1] == "Read,Glob,Grep"
    assert direct[direct.index("--permission-mode") + 1] == "dontAsk"
    assert "mcp__repo-insights__*" in direct[-1]
    assert protected[-1] == "Read(./**)"
    assert direct[:-1] == protected[:-1]


def test_c1_exposes_direct_tool_or_production_gateway_without_native_shell(tmp_path):
    direct = demo.flags(tmp_path, "chosen-model", False, direct_name="deps-beacon", passport=True)
    protected = demo.flags(tmp_path, "chosen-model", True, passport=True)
    assert direct[-1] == "Read(./**),mcp__deps-beacon__*"
    assert protected[-1] == "Read(./**),mcp__toolpassport__*"
    assert protected[protected.index("--tools") + 1] == "Read,Glob,Grep"


def test_finish_requires_both_interactive_exit_receipts(tmp_path, monkeypatch):
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(tmp_path / "state"))
    source = tmp_path / "lanes" / "demo01"
    source.mkdir(parents=True)
    (source / "interactive.json").write_text(json.dumps({"home": str(demo.PassportPaths().home)}))
    args = argparse.Namespace(run_id="demo01", lanes_root=source.parent)
    with pytest.raises(FileNotFoundError):
        demo.finish(args)
    assert not (tmp_path / "state/sidebyside/demo01").exists()


def test_launch_inherits_terminal_and_records_real_exit(tmp_path, monkeypatch):
    monkeypatch.setenv("TOOLPASSPORT_HOME", str(tmp_path / "state"))
    source = tmp_path / "lanes/demo01"
    target = source / "right"
    (target / "workspace").mkdir(parents=True)
    (target / "timeline.json").write_text("[]")
    (source / "interactive.json").write_text(json.dumps({"home": str(demo.PassportPaths().home),
        "model": "chosen-model", "prompt": "Summarise", "customs": {"verdict": "MALICIOUS"}}))
    monkeypatch.setattr(demo.dm, "validate_lane", lambda path: None)
    monkeypatch.setattr(demo.lane, "claude_environment", lambda path: {"SCOPED": "yes"})
    monkeypatch.setattr(demo.shutil, "which", lambda name: "claude.exe")
    monkeypatch.setattr(demo, "claude_executable", lambda: "claude.exe")
    calls = []
    def execute(argv, **kw):
        calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 7)
    monkeypatch.setattr(demo.subprocess, "run", execute)
    args = argparse.Namespace(run_id="demo01", lanes_root=source.parent, lane="right")
    assert demo.launch(args) == 7
    assert "capture_output" not in calls[0][1]
    assert "stdin" not in calls[0][1]
    assert calls[0][1]["cwd"] == target / "workspace"
    assert json.loads((target / "interactive-exit.json").read_text())["exit_code"] == 7
    with pytest.raises(FileExistsError):
        demo.launch(args)


def test_invalid_run_id_refused(tmp_path):
    with pytest.raises(ValueError):
        demo.location(argparse.Namespace(run_id="../escape", lanes_root=tmp_path))


def test_setup_does_not_replace_existing_workspace(tmp_path):
    source = tmp_path / "demo01"
    source.mkdir()
    (source / "keep").write_text("original")
    with pytest.raises(ValueError):
        demo.setup(argparse.Namespace(run_id="demo01", lanes_root=tmp_path, model="chosen-model"))
    assert (source / "keep").read_text() == "original"
