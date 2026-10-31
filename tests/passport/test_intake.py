"""Intake / source-sealing tests (INT-01..03)."""
from __future__ import annotations

import os

import pytest

from toolshield.passport import intake


def _inbox(tmp_path, files: dict):
    box = tmp_path / "inbox"
    box.mkdir(parents=True)
    for rel, content in files.items():
        p = box / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return box


def test_seal_freezes_and_hashes(tmp_path):
    box = _inbox(tmp_path, {"server.py": "print(1)\n", "pkg/util.py": "x=1\n"})
    sealed = intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap")
    assert sealed.file_count == 2
    assert sealed.source_digest.startswith("sha256:")
    assert (sealed.source_dir / "server.py").read_text() == "print(1)\n"
    # The sidecar manifest is written next to the snapshot.
    assert (tmp_path / "snap.source.json").is_file()


def test_digest_is_stable_and_content_sensitive(tmp_path):
    box1 = _inbox(tmp_path / "a", {"s.py": "print(1)\n"})
    box2 = _inbox(tmp_path / "b", {"s.py": "print(1)\n"})
    box3 = _inbox(tmp_path / "c", {"s.py": "print(2)\n"})
    d1 = intake.seal_source(box1, intake.KIND_MCP, tmp_path / "a/snap").source_digest
    d2 = intake.seal_source(box2, intake.KIND_MCP, tmp_path / "b/snap").source_digest
    d3 = intake.seal_source(box3, intake.KIND_MCP, tmp_path / "c/snap").source_digest
    assert d1 == d2 and d1 != d3


def test_later_reads_do_not_touch_inbox(tmp_path):
    box = _inbox(tmp_path, {"server.py": "print(1)\n"})
    sealed = intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap")
    # Deleting the inbox must not affect the frozen snapshot (INT-02).
    import shutil
    shutil.rmtree(box)
    assert (sealed.source_dir / "server.py").read_text() == "print(1)\n"


def test_rejects_unknown_kind(tmp_path):
    box = _inbox(tmp_path, {"a.py": "x\n"})
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, "binary_blob", tmp_path / "snap")


def test_rejects_file_count_limit(tmp_path):
    box = _inbox(tmp_path, {f"f{i}.txt": "x" for i in range(5)})
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap", max_files=3)


def test_rejects_byte_limit(tmp_path):
    box = _inbox(tmp_path, {"big.txt": "x" * 2048})
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap", max_bytes=1024)


def test_refuses_to_overwrite_existing_snapshot(tmp_path):
    box = _inbox(tmp_path, {"a.py": "x\n"})
    (tmp_path / "snap").mkdir()
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap")


def test_rejects_symlink_in_source(tmp_path):
    box = _inbox(tmp_path, {"real.py": "x\n"})
    link = box / "link.py"
    try:
        os.symlink(box / "real.py", link)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation not permitted on this host (Windows without privilege)")
    with pytest.raises(intake.IntakeError):
        intake.seal_source(box, intake.KIND_MCP, tmp_path / "snap")
