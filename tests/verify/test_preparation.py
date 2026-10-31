import argparse
from pathlib import Path
from types import SimpleNamespace

import pytest

from demo.sidebyside import control_client as cc, prepare_passports as prep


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


def test_command_templates_never_approve():
    with pytest.raises(ValueError):
        prep.template_command(["approve", "anything"], "assess", {})
    with pytest.raises(ValueError):
        prep.template_command(["assess", "approve"], "assess", {})


def test_missing_sample_records_block(monkeypatch, tmp_path):
    monkeypatch.setattr(prep, "ROOT", tmp_path)
    args = argparse.Namespace(budget="demo", mode="offline_execution", assess_argv=None, draft_argv=None)
    result = prep.prepare("A1-repo-insights", args)
    assert result["status"] == "blocked" and result["verdict"] is None
    assert result["passport_id"] is None and result["blocked_reason"]


def test_preparation_never_executes_approval_ast():
    import ast
    tree = ast.parse(Path(prep.__file__).read_text("utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    # No direct cli('approve', ...); template_command rejects it as well.
    assert not any(isinstance(n.func, ast.Name) and n.func.id == "cli" and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == "approve" for n in calls)
