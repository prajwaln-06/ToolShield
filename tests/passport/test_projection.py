"""Filtered projection and reviewed promotion (label: unit, real filesystem).
Covers SEC-02, RUN-02..06 and AT-10/AT-11 at the filesystem-logic level; the
real-container isolation proof is in test_cell_boundary.py."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from toolshield.passport.models import FileGrant
from toolshield.passport.projection import Projection, ProjectionError


def _host(tmp_path) -> Path:
    root = tmp_path / "host"
    (root / "project").mkdir(parents=True)
    (root / "project" / "in.txt").write_text("input data", encoding="utf-8")
    (root / "project" / "out.txt").write_text("old output", encoding="utf-8")
    (root / "project" / "secret.txt").write_text("UNRELATED SECRET", encoding="utf-8")
    return root


def _grants():
    return [FileGrant(path="workspace/project/in.txt", ops=["read"]),
            FileGrant(path="workspace/project/out.txt", ops=["read", "write"])]


def test_only_granted_files_are_materialized(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, _grants())
    info = proj.materialize()
    files = {p.relative_to(proj.workspace).as_posix() for p in proj.workspace.rglob("*") if p.is_file()}
    assert files == {"project/in.txt", "project/out.txt"}
    # The unrelated secret is absent by construction (SEC-02/RUN-06).
    assert not (proj.workspace / "project" / "secret.txt").exists()
    assert "workspace/project/in.txt" in info["copied"]


def test_write_to_granted_target_promotes_but_not_others(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, _grants())
    proj.materialize()
    (proj.workspace / "project" / "out.txt").write_text("new output", encoding="utf-8")
    report = proj.promote()
    decisions = {i.vpath: i.decision for i in report.items}
    assert decisions["workspace/project/out.txt"] == "promoted"
    assert (host / "project" / "out.txt").read_text() == "new output"
    # The read-only input was never writable and the secret never present.
    assert (host / "project" / "secret.txt").read_text() == "UNRELATED SECRET"


def test_out_of_scope_write_is_held_not_merged(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, _grants())
    proj.materialize()
    # The tool invents a new file with no write grant.
    (proj.workspace / "project" / "evil.txt").write_text("exfil", encoding="utf-8")
    # And overwrites a read-only granted file inside the projection.
    (proj.workspace / "project" / "in.txt").write_text("tampered", encoding="utf-8")
    report = proj.promote()
    decisions = {i.vpath: i.decision for i in report.items}
    assert decisions["workspace/project/evil.txt"] == "held_out_of_scope"
    assert decisions["workspace/project/in.txt"] == "held_out_of_scope"
    assert not (host / "project" / "evil.txt").exists()
    assert (host / "project" / "in.txt").read_text() == "input data"  # host unchanged (RUN-04)


def test_one_writable_target_does_not_make_project_writable(tmp_path):
    host = _host(tmp_path)
    (host / "project" / "config.ini").write_text("secure=1", encoding="utf-8")
    proj = Projection(tmp_path / "proj", host, [FileGrant(path="workspace/project/out.txt", ops=["read", "write"])])
    proj.materialize()
    # config.ini is not in the projection at all; a tool cannot even see it.
    assert not (proj.workspace / "project" / "config.ini").exists()
    (proj.workspace / "project" / "config.ini").write_text("secure=0", encoding="utf-8")  # out of scope
    proj.promote()
    assert (host / "project" / "config.ini").read_text() == "secure=1"  # AT-10/AT-11


def test_host_change_since_projection_is_a_conflict(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, _grants())
    proj.materialize()
    (proj.workspace / "project" / "out.txt").write_text("cell edit", encoding="utf-8")
    (host / "project" / "out.txt").write_text("concurrent host edit", encoding="utf-8")  # RUN-05
    report = proj.promote()
    item = next(i for i in report.items if i.vpath == "workspace/project/out.txt")
    assert item.decision == "held_conflict"
    assert (host / "project" / "out.txt").read_text() == "concurrent host edit"


def test_symlinked_host_target_is_held(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, [FileGrant(path="workspace/project/out.txt", ops=["read", "write"])])
    proj.materialize()
    (proj.workspace / "project" / "out.txt").write_text("x", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("victim", encoding="utf-8")
    target = host / "project" / "out.txt"
    target.unlink()
    try:
        os.symlink(outside, target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink unsupported without privilege")
    report = proj.promote()
    item = next(i for i in report.items if i.vpath == "workspace/project/out.txt")
    assert item.decision == "held_link"
    assert outside.read_text() == "victim"  # the link target was never written through


def test_deletion_is_held_in_p0(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, _grants())
    proj.materialize()
    (proj.workspace / "project" / "out.txt").unlink()
    report = proj.promote()
    item = next(i for i in report.items if i.vpath == "workspace/project/out.txt")
    assert item.decision == "deleted_held"
    assert (host / "project" / "out.txt").exists()


def test_grant_escaping_workspace_is_rejected(tmp_path):
    host = _host(tmp_path)
    proj = Projection(tmp_path / "proj", host, [FileGrant(path="workspace/../etc/passwd", ops=["read"])])
    with pytest.raises(ProjectionError):
        proj.materialize()
