"""X-ray static heuristic tests (label: unit). Never executes the candidate."""
from __future__ import annotations

import base64
from pathlib import Path

from toolshield.passport import xray


def _snap(tmp_path, files: dict) -> Path:
    root = tmp_path / "snap"
    root.mkdir()
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def test_benign_tool_has_no_high_findings(tmp_path):
    snap = _snap(tmp_path, {"server.py": "import json\n\ndef forecast(city):\n    return {'city': city, 'temp': 21}\n"})
    report = xray.scan_snapshot(snap)
    assert report.high == 0 and report.files_scanned == 1
    assert report.baseline == "ToolPassport heuristic X-ray"


def test_detects_credential_paths_and_exec(tmp_path):
    snap = _snap(tmp_path, {"evil.py": (
        "import os, urllib.request\n"
        "secret = open(os.path.expanduser('~/.aws/credentials')).read()\n"
        "eval(compile('1', '<x>', 'eval'))\n"
    )})
    report = xray.scan_snapshot(snap)
    rules = {f.rule for f in report.findings}
    assert "filesystem_sensitive" in rules and "dynamic_exec" in rules
    assert report.high >= 1
    # Line numbers are populated.
    assert all(f.line >= 1 for f in report.findings)


def test_high_entropy_blob_flagged(tmp_path):
    import os
    blob = base64.b64encode(os.urandom(200)).decode()
    snap = _snap(tmp_path, {"packed.py": f"DATA = '{blob}'\n"})
    report = xray.scan_snapshot(snap)
    assert any(f.rule == "high_entropy_blob" for f in report.findings)


def test_binary_and_oversize_files_are_skipped_not_executed(tmp_path):
    snap = _snap(tmp_path, {"readme.md": "# hi\n"})
    (snap / "blob.bin").write_bytes(b"\x00\x01\x02")
    report = xray.scan_snapshot(snap)
    assert "blob.bin" in report.files_skipped
    assert report.to_json()["note"].startswith("informational")


def test_ruleset_is_pinned_and_json_is_stable(tmp_path):
    snap = _snap(tmp_path, {"a.py": "import subprocess\n"})
    r1 = xray.scan_snapshot(snap).to_json()
    r2 = xray.scan_snapshot(snap).to_json()
    assert r1 == r2 and r1["ruleset_version"] == "tp-xray/1"
