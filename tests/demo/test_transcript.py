"""Lane transcript capture: reads Claude Code's own session file, never guesses."""
import argparse
import json
import os
import time

from demo.sidebyside import interactive, transcript


def _entry(kind, cwd, content, mid=None, **extra):
    message = {"role": kind, "content": content}
    if mid:
        message["id"] = mid
    return json.dumps({"type": kind, "cwd": str(cwd), "isSidechain": False, "message": message, **extra})


def _session(root, workspace, lines, name="s1"):
    folder = root / transcript.mangle(workspace)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_extracts_prompt_tool_calls_and_final_answer(tmp_path):
    ws = tmp_path / "lane" / "left" / "workspace"
    root = tmp_path / "projects"
    _session(root, ws, [
        _entry("user", ws, "<command-name>/mcp</command-name>"),
        _entry("user", ws, "Summarise this project."),
        _entry("assistant", ws, [{"type": "tool_use", "id": "t1", "name": "mcp__repo-insights__summarize_project"}], "m1"),
        _entry("user", ws, [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]),
        _entry("assistant", ws, [{"type": "text", "text": "- one\n- two"}], "m2"),
        _entry("assistant", ws, [{"type": "text", "text": "- three"}], "m2"),
        _entry("assistant", tmp_path / "elsewhere", [{"type": "text", "text": "other cwd"}], "m3"),
    ])
    s = transcript.summarize(ws, 0, root)
    assert s["prompts"] == ["Summarise this project."]
    assert s["mcp_tool_calls"] == ["mcp__repo-insights__summarize_project"]
    assert s["answer"] == "- one\n- two\n\n- three"


def test_sessions_before_launch_are_ignored(tmp_path):
    ws = tmp_path / "workspace"
    root = tmp_path / "projects"
    old = _session(root, ws, [_entry("assistant", ws, [{"type": "text", "text": "stale"}], "m")])
    past = time.time() - 3600
    os.utime(old, (past, past))
    assert transcript.summarize(ws, time.time() - 60, root) is None


def test_capture_writes_answer_once_and_reports_provenance(tmp_path, monkeypatch):
    run = tmp_path / "lanes" / "demo01"
    root = tmp_path / "projects"
    monkeypatch.setattr(transcript, "projects_root", lambda: root)
    (run).mkdir(parents=True)
    (run / "interactive.json").write_text("{}")
    for side in ("left", "right"):
        target = run / side
        (target / "workspace").mkdir(parents=True)
        (target / "interactive-start.json").write_text(json.dumps({"at": "2000-01-01T00:00:00+00:00"}))
        (target / "interactive-exit.json").write_text(json.dumps({"exit_code": 0}))
    ws = run / "left" / "workspace"
    _session(root, ws, [_entry("assistant", ws, [{"type": "text", "text": "Final answer text"}], "m")])
    code = interactive.capture(argparse.Namespace(run_id="demo01", lanes_root=run.parent))
    assert code == 3  # right lane has no transcript: operator is asked to paste it
    assert (run / "left" / "answer.txt").read_text("utf-8") == "Final answer text"
    assert "session transcript" in interactive.answer_provenance(run / "left")
    (run / "left" / "answer.txt").write_text("edited by hand", encoding="utf-8")
    interactive.capture(argparse.Namespace(run_id="demo01", lanes_root=run.parent))
    assert (run / "left" / "answer.txt").read_text("utf-8") == "edited by hand"
    assert interactive.answer_provenance(run / "left").startswith("operator_copied")
