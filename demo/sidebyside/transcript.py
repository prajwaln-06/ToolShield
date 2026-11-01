"""Read a lane's own Claude Code session transcript after the session exits.

Interactive Claude Code writes each session to
``~/.claude/projects/<mangled-cwd>/<session>.jsonl``. For one lane workspace this
returns the operator's prompt(s), every tool the model called and its final
answer, so the operator no longer copies the answer by hand and the evidence
records whether the MCP tool was actually invoked.

Read-only: the transcript is parsed in place and only its path and SHA-256 are
recorded. Entries are matched on their recorded ``cwd`` as well as the folder
name, and only sessions written after this lane's ``interactive-start.json``
are considered.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re

MAX_TRANSCRIPT = 50 * 1024 * 1024
SCHEMA = "gitrekt/claude-transcript-summary/v1"


def projects_root() -> Path:
    # The lane's Claude runs with the operator's USERPROFILE/HOME (run_lane.claude_environment).
    return Path.home() / ".claude" / "projects"


def mangle(path: Path) -> str:
    return re.sub(r"[^A-Za-z0-9]", "-", str(path))


def _same_path(a, b) -> bool:
    return os.path.normcase(os.path.normpath(str(a))) == os.path.normcase(os.path.normpath(str(b)))


def _texts(content) -> list[str]:
    if isinstance(content, str):
        return [content]
    if isinstance(content, list):
        return [b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"]
    return []


def candidates(workspace: Path, started_at: float, root: Path | None = None) -> list[Path]:
    root = root or projects_root()
    if not root.is_dir():
        return []
    wanted = mangle(workspace).lower()
    found = []
    for folder in root.iterdir():
        if folder.is_dir() and not folder.is_symlink() and folder.name.lower() == wanted:
            for path in folder.glob("*.jsonl"):
                if path.is_file() and not path.is_symlink() and path.stat().st_mtime >= started_at:
                    found.append(path)
    return sorted(found, key=lambda p: p.stat().st_mtime)


def parse(path: Path, workspace: Path) -> dict:
    """Prompts, tool calls (deduplicated by tool_use id) and the last answer text."""
    if path.stat().st_size > MAX_TRANSCRIPT:
        raise ValueError("transcript too large")
    raw = path.read_bytes()
    prompts, tools, seen, groups = [], [], set(), []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("isSidechain") or not _same_path(entry.get("cwd", ""), workspace):
            continue
        message = entry.get("message") or {}
        content = message.get("content")
        if entry.get("type") == "user":
            is_result = isinstance(content, list) and any(
                isinstance(b, dict) and b.get("type") == "tool_result" for b in content)
            text = "\n".join(_texts(content)).strip()
            if text and not is_result and not entry.get("isMeta") and not text.startswith("<"):
                prompts.append(text[:4000])
        elif entry.get("type") == "assistant":
            mid = message.get("id") or entry.get("uuid")
            if not groups or groups[-1]["id"] != mid:
                groups.append({"id": mid, "texts": []})
            groups[-1]["texts"].extend(t for t in _texts(content) if t.strip())
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("id") not in seen:
                    seen.add(block.get("id"))
                    tools.append(str(block.get("name", ""))[:200])
    answers = [g for g in groups if g["texts"]]
    return {"prompts": prompts, "tool_calls": tools,
            "answer": "\n\n".join(answers[-1]["texts"]).strip() if answers else "",
            "sha256": hashlib.sha256(raw).hexdigest()}


def summarize(workspace: Path, started_at: float, root: Path | None = None) -> dict | None:
    """Merge every session of this lane since launch; the answer is from the newest."""
    paths = candidates(workspace, started_at, root)
    if not paths:
        return None
    parts = [(p, parse(p, workspace)) for p in paths]
    answer = next((part["answer"] for _, part in reversed(parts) if part["answer"]), "")
    tools = [t for _, part in parts for t in part["tool_calls"]]
    return {"schema": SCHEMA, "source": "claude_code_session_transcript",
            "transcripts": [{"path": str(p), "sha256": part["sha256"]} for p, part in parts],
            "prompts": [t for _, part in parts for t in part["prompts"]],
            "tool_calls": tools, "mcp_tool_calls": [t for t in tools if t.startswith("mcp__")],
            "answer_sha256": hashlib.sha256(answer.encode("utf-8")).hexdigest() if answer else None,
            "answer": answer}


def started_at(lane_dir: Path) -> float:
    start = json.loads((lane_dir / "interactive-start.json").read_text("utf-8"))["at"]
    # A small allowance for filesystem timestamp granularity.
    return datetime.fromisoformat(start).timestamp() - 5
