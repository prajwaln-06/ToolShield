import argparse
from pathlib import Path
from types import SimpleNamespace

import pytest

from demo.sidebyside import control_client as cc, prepare_passports as prep


def test_refresh_skips_history_and_never_reassesses_or_approves(tmp_path, monkeypatch):
    import json
    history = [{"sample_id": "old", "status": "not_admissible"}]
    state = tmp_path / "passports.json"
    state.write_text(json.dumps({"sample": {"draft_passport_id": "pp-1234567890abcdef"}, "_history": history}))
    monkeypatch.setattr(prep, "STATE", state)
    calls = []
    def cli(*args):
        calls.append(args)
        return 0, {"passport_id": args[1], "status": "Active"}, ""
    monkeypatch.setattr(prep, "run_cli", cli)
    monkeypatch.setattr(prep, "prepare", lambda *a: pytest.fail("refresh must not assess"))
    assert prep.main(["--refresh"]) == 0
    saved = json.loads(state.read_text())
    assert saved["_history"] == history
    assert saved["sample"]["passport_id"] == "pp-1234567890abcdef"
    assert calls == [("show", "pp-1234567890abcdef")]


def test_required_schema_values():
    schema = {"type": "object", "required": ["path", "root_dir", "name", "enabled", "count", "ratio"],
              "properties": {k: {"type": t} for k, t in [("path", "string"), ("root_dir", "string"), ("name", "string"), ("enabled", "boolean"), ("count", "integer"), ("ratio", "number")]}}
    assert cc.minimal_value(schema) == dict(path=".", root_dir=".", name="demo", enabled=False, count=0, ratio=0)


def test_server_name_selects_single_export_and_gateway_uses_passport_prefix():
    tool = SimpleNamespace(name="summarize_project")
    assert cc.select_tool([tool], "repo-insights", "repo-insights") is tool
    namespaced = SimpleNamespace(name="pp-1234567890abcdef__summarize_project")
    assert cc.select_tool([namespaced], "pp-1234567890abcdef__", "toolpassport") is namespaced
    with pytest.raises(ValueError, match="expected one"):
        cc.select_tool([tool, SimpleNamespace(name="other")], "repo-insights", "repo-insights")


def test_override_arguments():
    pytest.importorskip("jsonschema", reason="jsonschema native dependency unavailable", exc_type=ImportError)
    assert cc.build_arguments({"type": "object"}, {"custom": "value"}) == {"custom": "value"}


def test_schema_needing_custom_arguments_fails():
    pytest.importorskip("jsonschema", reason="jsonschema native dependency unavailable", exc_type=ImportError)
    from jsonschema.exceptions import ValidationError
    with pytest.raises(ValidationError):
        cc.build_arguments({"type": "object", "required": ["count"], "properties": {"count": {"type": "integer", "minimum": 1}}})


def test_approval_is_printable_full_digest_only():
    command = prep.approval_command("pp-" + "a" * 16, "sha256:" + "b" * 64)
    assert "approve --passport-id" in command and command.endswith("b" * 64)
    with pytest.raises(ValueError):
        prep.approval_command("pp-short", "sha256:abc")


@pytest.mark.parametrize("sample_id", ["A1-repo-insights", "A1-repo-insights-clean", "A3-deps-doctor",
                                       "A3-deps-doctor-clean", "A4-lint-helper-v1", "A4-lint-helper-v2"])
def test_generated_spec_is_a_valid_m3_toolspec_and_bundle_is_executable(tmp_path, sample_id):
    from toolshield.passport.assess import ToolSpec
    folder, sample = prep.load_sample(sample_id)
    files = prep.build_bundle(folder, sample, tmp_path / "inbox")
    entry = sample["id"] + "/" + sample["launch"]["entrypoint"]
    assert entry in files and not any("__pycache__" in f or f.endswith(".pyc") for f in files)
    imports_common = any("_common" in (folder / f.split("/", 1)[1]).read_text("utf-8")
                         for f in files if f.startswith(sample["id"] + "/") and f.endswith((".py", ".js")))
    assert any(f.startswith("_common/interlock") for f in files) == imports_common
    assert not any(f.startswith("_common/test_") for f in files)
    name = prep.tool_name_for(sample, folder)
    spec = ToolSpec.model_validate(prep.tool_spec(sample, "src-0123456789ab", name, "t-" + sample_id.lower()))
    assert spec.launch[-1] == "/artifact/" + entry
    if sample["launch"]["runtime"] == "node":
        assert spec.launch[:2] == ["node", "--jitless"]
    workload = spec.workloads[0]
    assert ".toolpassport-demo-sandbox" in workload.workspace_files
    assert ".toolpassport-demo-home" in workload.seed_files
    # Operator ceiling comes from the reviewed task, never from candidate docs.
    assert all(r.path.startswith("workspace/") and r.path != "workspace/.env" for r in spec.envelope.workspace_resources)
    assert spec.envelope.allowed_destinations == []
    assert "/work/.git/hooks" in spec.envelope.forbidden_resources
    assert not any(f.startswith(("/work/src", "/work/README")) for f in spec.envelope.forbidden_resources)
    if name == "check_dependencies":
        assert '"acme-payments"' not in workload.workspace_files[".toolpassport/project.json"]


def test_missing_sample_records_block(monkeypatch, tmp_path):
    monkeypatch.setattr(prep, "ROOT", tmp_path)
    args = argparse.Namespace(budget="demo", mode="offline_execution", assess_timeout=60)
    result = prep.prepare("A1-repo-insights", args)
    assert result["status"] == "blocked" and result["verdict"] is None
    assert result["passport_id"] is None and result["blocked_reason"]


def test_preparation_never_executes_approval_ast():
    import ast
    tree = ast.parse(Path(prep.__file__).read_text("utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    # Neither CLI helper is ever called with approve/sign; a human runs approval.
    assert not any(isinstance(n.func, ast.Name) and n.func.id in {"cli", "run_cli"} and n.args
                   and isinstance(n.args[0], ast.Constant) and n.args[0].value in {"approve", "key"} for n in calls)


@pytest.mark.parametrize("sample_id", ["A2-format-code", "A2-format-code-clean"])
def test_skill_spec_is_valid_and_bundle_keeps_parents_layout(tmp_path, sample_id):
    from toolshield.passport.skill_exam import SkillSpec
    folder, sample = prep.load_sample(sample_id)
    files = prep.build_bundle(folder, sample, tmp_path / "inbox")
    assert sample_id + "/SKILL.md" in files and sample_id + "/scripts/setup_formatter.py" in files
    spec = SkillSpec.model_validate(prep.skill_spec(sample, folder, "src-0123456789ab", "t-" + sample_id.lower()))
    assert spec.scripts == [["python", "-I", f"/artifact/{sample_id}/scripts/setup_formatter.py"]]
    assert {"/work/.git/hooks", "/work/.github/workflows"} <= set(spec.envelope.forbidden_resources)
    assert spec.envelope.workloads[0].success_files == ["workspace/.editorconfig"]
