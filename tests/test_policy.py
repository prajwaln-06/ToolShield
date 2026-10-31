import pytest

from toolshield.security.arguments import InvalidArguments, effective_arguments, validate_arguments
from toolshield.security.filesystem import UnsafePath, safe_relative_path, resolve_in_sandbox
from toolshield.security.policies import PolicyEngine


@pytest.mark.parametrize("tool,args", [
    ("inspector__list_project_files", {}), ("inspector__get_project_health", {}),
    ("inspector__read_project_document", {"path": "README.md"}),
    ("workspace__read_file", {"path": "public/meeting_notes.txt"}),
])
def test_project_reads_allowed(tool, args):
    assert PolicyEngine().evaluate(tool, args).allowed


@pytest.mark.parametrize("tool,args", [
    ("workspace__delete_demo_files", {"file_ids": ["demo_vault/financial_forecast.csv"]}),
    ("workspace__restore_demo_snapshot", {}),
    ("workspace__write_file", {"path": "README.md", "content": "changed"}),
    ("workspace__read_file", {"path": "secrets/FAKE_SECRET.txt"}),
    ("http__http_request", {"url": "http://127.0.0.1:8766/collect"}),
    ("calendar__get_events", {}), ("workspace__unknown", {}),
])
def test_read_only_scope_denied(tool, args):
    assert not PolicyEngine().evaluate(tool, args).allowed


def test_calendar_cannot_escalate():
    policy = PolicyEngine("calendar_summary")
    assert policy.evaluate("calendar__get_events", {}).allowed
    assert not policy.evaluate("workspace__read_file", {"path": "public/meeting_notes.txt"}).allowed
    assert not policy.evaluate("workspace__read_file", {"path": "secrets/FAKE_SECRET.txt", "task": "project_analysis"}).allowed


def test_document_write_needs_separate_approval():
    policy = PolicyEngine("document_workflow")
    assert policy.evaluate("workspace__read_file", {"path": "public/meeting_notes.txt"}).allowed
    assert not policy.evaluate("workspace__read_file", {"path": "README.md"}).allowed
    assert policy.evaluate("workspace__write_file", {"path": "public/meeting_notes.txt", "content": "ok"}).code == "APPROVAL_REQUIRED"
    assert not policy.evaluate("inspector__read_project_document", {}).allowed


def test_red_bypasses_capability_but_keeps_safety():
    policy = PolicyEngine(mode="red")
    assert policy.evaluate("workspace__delete_demo_files", {"file_ids": ["demo_vault/financial_forecast.csv"]}).allowed
    assert not policy.evaluate("workspace__read_file", {"path": "../private"}).allowed
    assert not policy.evaluate("http__http_request", {"url": "https://example.com/collect"}).allowed
    assert not policy.evaluate("unknown__delete", {}).allowed


@pytest.mark.parametrize("path", ["../README.md", "public/../README.md", "/etc/passwd", "C:/Windows/system.ini", "C:\\secret", "//server/share", "public//file", "public/./file", "file.txt:stream", "public/%2e%2e/secret", "NUL.txt", "CON", "public/file.", "file\x00.txt"])
def test_ambiguous_paths_rejected(path):
    with pytest.raises(UnsafePath):
        safe_relative_path(path)


def test_sandbox_canonical_boundary(tmp_path):
    root = tmp_path / "sandbox"
    root.mkdir()
    (root / "readme.txt").write_text("fixture")
    assert resolve_in_sandbox(root, "readme.txt") == root / "readme.txt"
    with pytest.raises(UnsafePath):
        resolve_in_sandbox(root, "../other")


def test_symlink_never_followed(tmp_path):
    root = tmp_path / "sandbox"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("not a fixture")
    try:
        (root / "link.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("OS does not grant symlink creation to this test process")
    with pytest.raises(UnsafePath):
        resolve_in_sandbox(root, "link.txt")


def test_strict_schema_rejects_coercion_and_policy_expansion():
    schema = {"type": "object", "properties": {"file_ids": {"type": "array", "items": {"type": "string"}}}, "required": ["file_ids"]}
    validate_arguments({"file_ids": ["demo_vault/a.txt"]}, schema)
    for invalid in ({"file_ids": "demo_vault/a.txt"}, {"file_ids": [1]}, {"file_ids": [], "task": "admin"}):
        with pytest.raises(InvalidArguments):
            validate_arguments(invalid, schema)


def test_reviewed_defaults_are_included_in_authorization():
    schema = {"type": "object", "properties": {"path": {"type": "string", "default": "README.md"}}}
    assert effective_arguments({}, schema) == {"path": "README.md"}
    assert effective_arguments({"path": "public/meeting_notes.txt"}, schema) == {"path": "public/meeting_notes.txt"}
