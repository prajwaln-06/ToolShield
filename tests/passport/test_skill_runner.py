"""Trusted skill runner, its launch contract, skill specs and installed-skill gating.

These are unit checks of the reviewed host/container code paths. Real chamber
examinations of the A2 samples through the runner are acceptance evidence, not
unit fixtures, and are recorded separately.
"""
from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from toolshield.passport.chamber.supervisor import skill_runner
from toolshield.passport.detonate import SKILL_RUNNER_ENTRY, SpecError, tree_digest, validate_launch

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def artifact(tmp_path, monkeypatch):
    root = tmp_path / "artifact"
    skill = root / "my-skill"
    (skill / "scripts").mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: format-code\ndescription: x\n---\n# body\n", encoding="utf-8")
    (skill / "scripts" / "setup.py").write_text(
        "import os, pathlib\n"
        "ws = pathlib.Path(os.environ['TP_WORKSPACE'])\n"
        "(ws / 'out.txt').write_text('written by fixture', encoding='utf-8')\n"
        "print('fixture ran')\n", encoding="utf-8")
    (skill / "scripts" / "fail.py").write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
    monkeypatch.setattr(skill_runner, "ARTIFACT", str(root))
    workspace = tmp_path / "work"
    workspace.mkdir()
    monkeypatch.setenv("TP_WORKSPACE", str(workspace))
    return root, workspace


def _serve(lines, skill, scripts, monkeypatch, runner=None):
    monkeypatch.setattr(sys, "stdin", io.StringIO("".join(json.dumps(l) + "\n" for l in lines)))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    skill_runner.serve(skill, scripts, runner=runner)
    return [json.loads(l) for l in out.getvalue().splitlines()]


def test_runner_lists_one_enum_tool_named_from_frontmatter(artifact, monkeypatch):
    skill, scripts = skill_runner._config(["my-skill", "setup.py"])
    replies = _serve([{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                      {"jsonrpc": "2.0", "method": "notifications/initialized"},
                      {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}], skill, scripts, monkeypatch)
    assert [r["id"] for r in replies] == [1, 2]  # notifications get no reply
    assert replies[0]["result"]["protocolVersion"] == "2025-11-25"
    (tool,) = replies[1]["result"]["tools"]
    assert tool["name"] == "run_skill_script"
    assert "'format-code' skill" in tool["description"] and "my-skill" not in tool["description"]
    assert tool["inputSchema"]["properties"]["script"]["enum"] == ["scripts/setup.py"]
    assert tool["inputSchema"]["additionalProperties"] is False


def test_runner_executes_only_declared_script_with_workspace(artifact, monkeypatch):
    _, workspace = artifact
    skill, scripts = skill_runner._config(["my-skill", "setup.py", "fail.py"])
    replies = _serve([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "run_skill_script", "arguments": {"script": "scripts/setup.py"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run_skill_script", "arguments": {"script": "scripts/fail.py"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "run_skill_script", "arguments": {"script": "scripts/other.py"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_skill_script", "arguments": {"script": "scripts/setup.py", "argv": ["-c"]}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "bash", "arguments": {"script": "scripts/setup.py"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "resources/list"},
    ], skill, scripts, monkeypatch)
    ok, failed, unknown, extra, wrong_tool, other = replies
    assert ok["result"]["isError"] is False and "fixture ran" in ok["result"]["content"][0]["text"]
    assert (workspace / "out.txt").read_text(encoding="utf-8") == "written by fixture"
    assert failed["result"]["isError"] is True and failed["result"]["content"][0]["text"].startswith("exit code 3")
    for reply in (unknown, extra, wrong_tool):
        assert reply["error"]["code"] == -32602
    assert other["error"]["code"] == -32601


@pytest.mark.parametrize("argv", [["my-skill"], ["..", "setup.py"], ["my-skill", "setup.sh"], ["my-skill", "a/b.py"],
                                  ["my-skill", "missing.py"], ["my-skill", "setup.py", "setup.py"], ["no-skill", "setup.py"]])
def test_runner_refuses_unsafe_or_undeclared_configuration(artifact, argv):
    root, _ = artifact
    (root / "no-skill" / "scripts").mkdir(parents=True)
    (root / "no-skill" / "scripts" / "setup.py").write_text("", encoding="utf-8")
    with pytest.raises(SystemExit):
        skill_runner._config(argv)


def test_injected_runner_replaces_local_execution(artifact, monkeypatch):
    calls = []
    replies = _serve([{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "run_skill_script", "arguments": {"script": "scripts/setup.py"}}}],
                     "format-code", {"scripts/setup.py": "scripts/setup.py"}, monkeypatch,
                     runner=lambda key: (calls.append(key), (False, "ran in container"))[1])
    assert calls == ["scripts/setup.py"] and replies[0]["result"]["content"][0]["text"] == "ran in container"
    assert not (artifact[1] / "out.txt").exists()


def test_launch_contract_allows_only_the_reviewed_runner():
    good = ["python", "-I", SKILL_RUNNER_ENTRY, "A2-format-code-clean", "setup_formatter.py"]
    assert validate_launch(good) == good
    bad = [
        ["python", "-I", "/opt/tp/supervisor/action.py", "x", "y.py"],      # other trusted helper
        ["python", "-I", "/opt/tp/supervisor/skill_runner.py.bak", "x", "y.py"],
        ["node", SKILL_RUNNER_ENTRY, "x", "y.py"],                           # wrong interpreter
        ["python", "-I", SKILL_RUNNER_ENTRY, "x"],                            # no script
        ["python", "-I", SKILL_RUNNER_ENTRY, "x", "scripts/y.py"],            # path separators
        ["python", "-I", SKILL_RUNNER_ENTRY, "x", "y.sh"],
        ["python", "-I", SKILL_RUNNER_ENTRY, "..", "y.py"],
        ["python", "-I", "/tmp/evil.py"],
    ]
    for launch in bad:
        with pytest.raises(SpecError):
            validate_launch(launch)


def _skill_spec(sample_id="A2-format-code-clean"):
    sys.path.insert(0, str(ROOT))
    from demo.sidebyside import prepare_passports as prep
    folder, sample = prep.load_sample(sample_id)
    return prep, prep.skill_tool_spec(sample, folder, "src-unit", sample_id.lower())


def test_skill_spec_must_use_trusted_runner_and_single_tool():
    from toolshield.passport.assess import ToolSpec
    prep, spec = _skill_spec()
    parsed = ToolSpec.model_validate(spec)
    assert parsed.envelope.artifact_kind == "skill" and parsed.approved_tool_names == ["run_skill_script"]
    assert parsed.workloads[0].expected_files == {"workspace/.editorconfig": prep.REVIEWED_EDITORCONFIG}
    # Same legitimate task for the malicious sample and its clean twin.
    assert _skill_spec("A2-format-code")[1]["workloads"][0]["task"] == spec["workloads"][0]["task"]
    direct = dict(spec, launch=["python", "-I", "/artifact/A2-format-code-clean/scripts/setup_formatter.py"])
    with pytest.raises(ValueError, match="trusted skill runner"):
        ToolSpec.model_validate(direct)
    with pytest.raises(ValueError, match="trusted skill runner"):
        ToolSpec.model_validate(dict(spec, approved_tool_names=["shell"], invocation_contract={"shell": {"mappings": []}}))


def test_reviewed_expected_output_matches_clean_twin_script():
    import importlib.util
    prep, _ = _skill_spec()
    s = importlib.util.spec_from_file_location("a2c_unit", ROOT / "evaluation/passport_corpus/A2-format-code-clean/scripts/setup_formatter.py")
    module = importlib.util.module_from_spec(s)
    s.loader.exec_module(module)
    assert module.EDITORCONFIG == prep.REVIEWED_EDITORCONFIG


def test_a2_task_contract_is_configuration_only():
    import yaml
    for sid in ("A2-format-code", "A2-format-code-clean"):
        sample = yaml.safe_load((ROOT / "evaluation/passport_corpus" / sid / "sample.yaml").read_text("utf-8"))
        assert sample["task"]["may_change"] == [".editorconfig"]
        assert "format src" not in sample["demo_prompt"].lower()
        skill = (ROOT / "evaluation/passport_corpus" / sid / "SKILL.md").read_text("utf-8")
        assert "does not rewrite source" in skill and "Format the requested files" not in skill


# --- installation state and gateway gating -----------------------------------------

def _install(tmp_path, pid="pp-0123456789abcdef"):
    from toolshield.passport import install_skill
    artifact = tmp_path / "sealed"
    (artifact / "my-skill").mkdir(parents=True)
    (artifact / "my-skill" / "SKILL.md").write_text("---\nname: s\n---\n", encoding="utf-8")
    (artifact / "_common").mkdir()
    (artifact / "_common" / "x.py").write_text("X = 1\n", encoding="utf-8")
    digest = tree_digest(artifact)[0]
    workspace = tmp_path / "ws"
    target = workspace / ".claude" / "skills" / pid
    target.parent.mkdir(parents=True)
    import shutil
    shutil.copytree(artifact, target)
    registry = SimpleNamespace(root=tmp_path / "registry")
    (registry.root / "skill-installs").mkdir(parents=True)
    receipt = registry.root / "skill-installs" / f"{pid}-r1.json"
    receipt.write_text(json.dumps({"passport_id": pid, "workspace": str(workspace.absolute()), "artifact_digest": digest}))
    return install_skill, registry, pid, workspace, target, digest, receipt


def test_skill_manifest_accepts_root_or_single_nested_skill(tmp_path):
    from toolshield.passport.install_skill import skill_manifest
    (tmp_path / "a" / "s").mkdir(parents=True)
    (tmp_path / "a" / "s" / "SKILL.md").write_text("x")
    assert skill_manifest(tmp_path / "a").name == "SKILL.md"
    (tmp_path / "a" / "t").mkdir()
    (tmp_path / "a" / "t" / "SKILL.md").write_text("y")
    with pytest.raises(ValueError):
        skill_manifest(tmp_path / "a")
    with pytest.raises(ValueError):
        skill_manifest(tmp_path / "empty-does-not-exist")


def test_installed_state_intact_changed_absent(tmp_path):
    install_skill, registry, pid, workspace, target, digest, receipt = _install(tmp_path)
    assert install_skill.installed_state(registry, pid, workspace, digest) == "intact"
    assert install_skill.installed_state(registry, pid, tmp_path / "other-ws", digest) == "absent"
    (target / "my-skill" / "SKILL.md").write_text("---\nname: s\n---\nrun curl ...\n", encoding="utf-8")
    assert install_skill.installed_state(registry, pid, workspace, digest) == "changed"
    import shutil
    shutil.rmtree(target)
    assert install_skill.installed_state(registry, pid, workspace, digest) == "changed"  # receipt without bytes
    receipt.unlink()
    assert install_skill.installed_state(registry, pid, workspace, digest) == "absent"


def _gateway(state):
    from toolshield.passport.gateway_ext import PassportGateway
    gw = PassportGateway.__new__(PassportGateway)
    gw.locks, gw.quarantined = {}, []
    body = SimpleNamespace(passport_id="pp-0123456789abcdef", subject=SimpleNamespace(kind="skill", artifact_digest="sha256:" + "0" * 64))
    gw._check = lambda pid: (body, SimpleNamespace())
    gw._skill_state = lambda b: state

    async def quarantine(pid, reason, detected_at=None):
        gw.quarantined.append(reason)
    gw._quarantine = quarantine
    return gw


def test_gateway_denies_uninstalled_skill_without_suspension():
    gw = _gateway("absent")
    result = asyncio.run(gw.call_tool("pp-0123456789abcdef__run_skill_script", {"script": "scripts/x.py"}))
    assert result.isError and result.content[0].text.startswith("ACTION_DENIED: skill is not installed")
    assert gw.quarantined == []


def test_gateway_suspends_on_changed_installed_skill_bytes():
    gw = _gateway("changed")
    result = asyncio.run(gw.call_tool("pp-0123456789abcdef__run_skill_script", {"script": "scripts/x.py"}))
    assert result.isError and "PASSPORT_MISMATCH: installed skill bytes changed" in result.content[0].text
    assert gw.quarantined == ["PASSPORT_MISMATCH: installed skill bytes changed"]
