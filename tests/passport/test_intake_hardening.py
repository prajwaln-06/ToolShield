"""Intake hardening regressions for review finding 2 (label: unit, real
filesystem; Windows junction tests use mklink /J which needs no privilege)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from toolshield.passport import intake


def _box(root: Path, files: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return root


def _junction(link: Path, target: Path) -> None:
    if os.name != "nt":
        os.symlink(target, link, target_is_directory=True)
        return
    res = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if res.returncode != 0:
        pytest.skip("junction creation unavailable")


def test_single_hard_link_to_outside_file_rejected(tmp_path):
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("synthetic outside content", encoding="utf-8")
    box = _box(tmp_path / "inbox", {"server.py": "x=1\n"})
    try:
        os.link(outside, box / "linked.txt")
    except OSError:
        pytest.skip("hard links unsupported on this filesystem")
    assert (box / "linked.txt").stat().st_nlink == 2
    with pytest.raises(intake.IntakeError, match="Hard-linked"):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "state" / "snap")
    assert not (tmp_path / "state" / "snap").exists()


def test_junction_inside_inbox_rejected(tmp_path):
    target = _box(tmp_path / "elsewhere", {"secret.txt": "s"})
    box = _box(tmp_path / "inbox", {"server.py": "x=1\n"})
    _junction(box / "jdir", target)
    with pytest.raises(intake.IntakeError, match="(?i)link|junction|reparse"):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "state" / "snap")


def test_inbox_ancestor_junction_rejected(tmp_path):
    real = _box(tmp_path / "real" / "inbox", {"server.py": "x=1\n"})
    _junction(tmp_path / "alias", real.parent)
    with pytest.raises(intake.IntakeError, match="(?i)link|junction|resolves"):
        intake.seal_source(tmp_path / "alias" / "inbox", intake.KIND_MCP, tmp_path / "state" / "snap")


def test_destination_ancestor_junction_rejected(tmp_path):
    box = _box(tmp_path / "inbox", {"server.py": "x=1\n"})
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    _junction(tmp_path / "statealias", elsewhere)
    with pytest.raises(intake.IntakeError, match="(?i)link|junction"):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "statealias" / "snap")


def test_destination_inside_inbox_rejected(tmp_path):
    box = _box(tmp_path / "inbox", {"server.py": "x=1\n"})
    with pytest.raises(intake.IntakeError, match="contain one another"):
        intake.seal_source(box, intake.KIND_MCP, box / "snap")


def test_inbox_inside_destination_rejected(tmp_path):
    box = _box(tmp_path / "dest" / "inbox", {"server.py": "x=1\n"})
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "dest")


def test_configured_roots_are_enforced(tmp_path):
    roots = intake.IntakeRoots(inbox_root=tmp_path / "inboxes", state_root=tmp_path / "state")
    (tmp_path / "state").mkdir()
    good = _box(tmp_path / "inboxes" / "tool1", {"server.py": "x=1\n"})
    stray = _box(tmp_path / "stray", {"server.py": "x=1\n"})
    with pytest.raises(intake.IntakeError, match="inbox root"):
        intake.seal_source(stray, intake.KIND_MCP, tmp_path / "state" / "a", roots=roots)
    with pytest.raises(intake.IntakeError, match="state root"):
        intake.seal_source(good, intake.KIND_MCP, tmp_path / "other" / "b", roots=roots)
    sealed = intake.seal_source(good, intake.KIND_MCP, tmp_path / "state" / "c", roots=roots)
    assert sealed.file_count == 1


def test_copy_time_change_is_detected(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("original", encoding="utf-8")
    before = p.lstat()
    p.write_text("changed after validation!", encoding="utf-8")
    with pytest.raises(intake.IntakeError, match="changed"):
        intake._read_verified(p, before)


def test_copy_time_replacement_is_detected(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("same-size", encoding="utf-8")
    before = p.lstat()
    os.remove(p)
    p.write_text("same-size", encoding="utf-8")  # new inode/mtime, same bytes
    with pytest.raises(intake.IntakeError):
        intake._read_verified(p, before)


def test_post_copy_verification_detects_divergence(tmp_path):
    snap = _box(tmp_path / "snap", {"a.py": "x"})
    with pytest.raises(intake.IntakeError, match="verification"):
        intake._verify_snapshot(snap, [{"path": "a.py", "sha256": "0" * 64}])
    with pytest.raises(intake.IntakeError, match="verification"):
        intake._verify_snapshot(snap, [])  # an extra file is also divergence


def test_sealed_snapshot_tamper_detected_and_inbox_edits_do_not_propagate(tmp_path):
    box = _box(tmp_path / "inbox", {"server.py": "print(1)\n"})
    sealed = intake.seal_source(box, intake.KIND_MCP, tmp_path / "state" / "snap")
    assert intake.verify_sealed(sealed.source_dir, sealed.source_digest, intake.KIND_MCP)
    (box / "server.py").write_text("print('inbox edited')\n", encoding="utf-8")  # AT-14 second clause
    assert (sealed.source_dir / "server.py").read_text() == "print(1)\n"
    assert intake.verify_sealed(sealed.source_dir, sealed.source_digest, intake.KIND_MCP)
    (sealed.source_dir / "server.py").write_text("print('snapshot tampered')\n", encoding="utf-8")
    assert not intake.verify_sealed(sealed.source_dir, sealed.source_digest, intake.KIND_MCP)


def test_failed_intake_leaves_no_partial_snapshot(tmp_path, monkeypatch):
    box = _box(tmp_path / "inbox", {"a.py": "1", "b.py": "2"})
    calls = {"n": 0}
    real = intake._read_verified

    def flaky(path, before):
        calls["n"] += 1
        if calls["n"] == 2:
            raise intake.IntakeError("File changed while copying: injected")
        return real(path, before)

    monkeypatch.setattr(intake, "_read_verified", flaky)
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "state" / "snap")
    assert not (tmp_path / "state" / "snap").exists()
