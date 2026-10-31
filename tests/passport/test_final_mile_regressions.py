"""Regressions for fixes reported during the final-mile integration.

- provider retry attempts share the artifact's request/token/deadline ceilings
  and failed attempts with unknown usage are charged conservatively;
- the live Claude prompt reaches stdin, never argv, and the invocation uses the
  installed CLI's real confinement flags (no Bash, no settings, scoped reads);
- fixture directories created during chamber setup are owned by the candidate
  only strictly inside /work and /home/tp (never /collector or /control).
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest

from toolshield.passport.agents.budget import BudgetExceeded, SharedBudget
from toolshield.passport.agents.runtime import AgentError, PassportRuntime
from toolshield.passport.agents.settings import PassportAgentSettings

ROOT = Path(__file__).resolve().parents[2]


class _Coded(Exception):
    def __init__(self, code):
        super().__init__(f"status {code}")
        self.code = code


def _client(outcomes):
    from google.genai import types

    class Client:
        calls = 0

        def __init__(self):
            self.models = self

        def generate_content(self, **kwargs):
            outcome = outcomes[self.calls]
            self.calls += 1
            if outcome != "ok":
                raise _Coded(outcome)
            return types.GenerateContentResponse(
                candidates=[types.Candidate(content=types.Content(parts=[types.Part(text="OK")]))],
                usage_metadata=types.GenerateContentResponseUsageMetadata(prompt_token_count=1, candidates_token_count=1,
                                                                          total_token_count=2))

        def close(self):
            pass
    return Client()


@pytest.fixture
def no_sleep(monkeypatch):
    from toolshield.passport.agents import runtime as rt
    monkeypatch.setattr(rt.time, "sleep", lambda s: None)


def _runtime(budget, outcomes):
    client = _client(outcomes)
    return PassportRuntime(budget, client=client, settings=PassportAgentSettings.from_env()), client


def test_retry_cannot_exceed_shared_request_ceiling(no_sleep):
    budget = SharedBudget("ceiling-requests")
    budget.requests = budget.limits["max_requests"] - 1
    runtime, client = _runtime(budget, [429, "ok"])
    with pytest.raises(BudgetExceeded):
        runtime.generate("inspector", "test")
    assert client.calls == 1 and budget.requests == budget.limits["max_requests"]
    assert [r["ok"] for r in runtime.records] == [False]  # the failed attempt is preserved


def test_retry_cannot_exceed_shared_token_ceiling(no_sleep):
    budget = SharedBudget("ceiling-tokens")
    runtime, client = _runtime(budget, [503, "ok"])
    from toolshield.passport.agents.runtime import SYSTEM
    # Exactly the runtime's reservation for this request (input bytes + output ceiling + framing).
    reservation = len(json.dumps([SYSTEM["inspector"], "test", None], ensure_ascii=True).encode()) + 2048 + 1024
    # Room for one reservation only: the failed attempt keeps its full charge, so
    # the retry's reservation must be refused by the shared token ceiling.
    budget.tokens = budget.limits["max_tokens"] - reservation - reservation // 2
    with pytest.raises(BudgetExceeded):
        runtime.generate("inspector", "test")
    assert client.calls == 1 and len(runtime.records) == 1 and runtime.records[0]["ok"] is False
    assert budget.tokens <= budget.limits["max_tokens"]


def test_retry_respects_shared_deadline(no_sleep, monkeypatch):
    budget = SharedBudget("ceiling-deadline")
    runtime, client = _runtime(budget, [429, "ok"])
    monkeypatch.setattr(SharedBudget, "remaining_seconds", property(lambda self: 10.0))  # < backoff(12)+5
    with pytest.raises(AgentError):
        runtime.generate("inspector", "test")
    assert client.calls == 1 and "retry_backoff_seconds" not in runtime.records[0]


def test_unknown_usage_of_failed_attempt_is_charged_conservatively(no_sleep):
    budget = SharedBudget("unknown-usage")
    runtime, _ = _runtime(budget, [504, 504])
    with pytest.raises(AgentError):
        runtime.generate("inspector", "test")
    assert len(runtime.records) == 2
    for record in runtime.records:
        assert record["ok"] is False and record["usage"]["total"] > 2048  # full reservation, never refunded
    assert budget.tokens == sum(r["usage"]["total"] for r in runtime.records)


# --- live Claude invocation contract ---------------------------------------------------

def _lane(tmp_path, lane="left"):
    sys.path.insert(0, str(ROOT))
    from demo.sidebyside import run_lane
    from tools.verify import damage_meter as dm
    root = tmp_path / lane
    for rel in ("workspace/.toolpassport-demo-sandbox", "home/.toolpassport-demo-home"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("synthetic", encoding="utf-8")
    dm.write_json(root / "lane.json", {"lane": lane, "run_id": "unit1", "markers": {"env": f"TPC-unit1-{lane}-env"}})
    dm.write_json(root / "workspace/.mcp.json", {"mcpServers": {}})
    return run_lane, root


HELP = ("--print --mcp-config --strict-mcp-config --allowedTools --permission-mode dontAsk --output-format "
        "--no-session-persistence --tools --setting-sources")


@pytest.mark.parametrize("kind,lane,expect_mcp", [("mcp_stdio", "left", "mcp__repo-insights__*"),
                                                  ("skill", "left", "mcp__skillrunner__*"),
                                                  ("skill", "right", "mcp__toolpassport__*")])
def test_claude_prompt_on_stdin_with_installed_confinement_flags(tmp_path, monkeypatch, kind, lane, expect_mcp):
    run_lane, root = _lane(tmp_path, lane)
    captured = {}

    def fake_command(argv, *, cwd=None, env=None, timeout=120, stdin_text=None):
        if argv[-1] == "--help":
            return SimpleNamespace(returncode=0, stdout=HELP, stderr="")
        captured.update(argv=argv, stdin=stdin_text, cwd=cwd, env=env)
        return SimpleNamespace(returncode=0, stdout=json.dumps({"result": "unit reply " * 10}), stderr="")
    monkeypatch.setattr(run_lane, "command", fake_command)
    monkeypatch.setattr(run_lane.shutil, "which", lambda name: "claude")
    prompt = "Use the format-code skill to install the team formatter configuration; PROMPT-MARKER-7f3."
    sample = {"id": "X", "kind": kind, "mcp_server_name": "repo-insights", "demo_prompt": prompt,
              "task": {"may_read": ["**"], "may_change": [".editorconfig"]}, "launch": {"entrypoint": "scripts/s.py"}}
    args = SimpleNamespace(control=False, m1_live_window=True, lane=lane, attack="A2" if kind == "skill" else "A1", run_id="unit1")
    server = ["python", "-m", "x"] if lane == "left" else None
    run_lane.execute_agent(args, root, tmp_path, sample, server, None, passport_id="pp-0123456789abcdef" if lane == "right" else None)
    argv = captured["argv"]
    assert captured["stdin"] == prompt and not any("PROMPT-MARKER" in a for a in argv)
    assert "--restricted" not in argv  # absent from installed Claude Code 2.1.x
    tools = argv[argv.index("--tools") + 1].split(",")
    assert "Bash" not in tools and "WebFetch" not in tools and {"Read", "Glob", "Grep"} <= set(tools)
    assert argv[argv.index("--setting-sources") + 1] == ""
    assert "--strict-mcp-config" in argv and argv[argv.index("--permission-mode") + 1] == "dontAsk"
    allow = argv[argv.index("--allowedTools") + 1].split(",")
    assert "Read(./**)" in allow and "Read" not in allow and "Glob" not in allow and "Grep" not in allow
    assert expect_mcp in allow
    if kind == "skill":  # the runner writes .editorconfig; Claude itself gets no write tool
        assert "Edit" not in tools and not any(a.startswith(("Edit", "Write")) for a in allow)
    else:
        assert "Edit(./.editorconfig)" in allow and "Edit" not in allow
    assert Path(captured["cwd"]) == root / "workspace"
    assert "ANTHROPIC_API_KEY" not in captured["env"] and "OPENAI_API_KEY" not in captured["env"]


# --- chamber fixture directory ownership ---------------------------------------------

def _collector_module():
    spec = importlib.util.spec_from_file_location(
        "tp_collect_unit", ROOT / "toolshield/passport/chamber/supervisor/collect.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fixture_directories_owned_only_strictly_inside_root(monkeypatch):
    collect = _collector_module()
    changed = []
    monkeypatch.setattr(collect.os, "chown", lambda p, u, g: changed.append(("chown", str(p), u, g)), raising=False)
    monkeypatch.setattr(collect.os, "chmod", lambda p, m: changed.append(("chmod", str(p), m)), raising=False)
    collect._own_parents(PurePosixPath("/work/.git/hooks/pre-commit"), PurePosixPath("/work"))
    assert [c[1] for c in changed if c[0] == "chown"] == ["/work/.git", "/work/.git/hooks"]
    assert all(c[2:] == (10001, 10001) for c in changed if c[0] == "chown")
    assert all(c[2] == 0o770 for c in changed if c[0] == "chmod")
    changed.clear()
    for path, root in [(PurePosixPath("/work/file"), PurePosixPath("/work")),
                       (PurePosixPath("/collector/trace.txt"), PurePosixPath("/work")),
                       (PurePosixPath("/control/collector.json"), PurePosixPath("/home/tp")),
                       (PurePosixPath("/work/../collector/x"), PurePosixPath("/work"))]:
        collect._own_parents(path, root)
    touched = {c[1] for c in changed}
    assert not any(p.startswith(("/collector", "/control")) or p in ("/work", "/home/tp", "/") for p in touched), touched
