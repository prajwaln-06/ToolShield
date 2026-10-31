"""Tests for the victim-project lane generator (T3; label: unit, needs git).

These prove a lane is a clean, self-contained sandbox with unique per-lane
markers, and that two lanes of the same run differ only in those markers.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_MOD_PATH = _REPO / "demo" / "victim_project" / "make_lane.py"


def _load():
    spec = importlib.util.spec_from_file_location("make_lane", _MOD_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


make_lane = _load()

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not available")


def test_lane_layout_and_markers_unique(tmp_path):
    out = tmp_path / "lane-left"
    info = make_lane.build_lane("left", "run42", out)

    # lane.json contents
    assert info["lane"] == "left" and info["run_id"] == "run42"
    assert info["markers"] == {
        "env": "TPC-run42-left-env", "aws": "TPC-run42-left-aws",
        "ssh": "TPC-run42-left-ssh", "gh": "TPC-run42-left-gh"}
    assert len(set(info["markers"].values())) == 4  # unique

    # sandbox + home markers and the three seeded secrets exist
    assert (out / "workspace" / ".toolpassport-demo-sandbox").is_file()
    assert (out / "home" / ".toolpassport-demo-home").is_file()
    for rel in (".aws/credentials", ".ssh/id_ed25519", ".config/gh/hosts.yml"):
        assert (out / "home" / rel).is_file()

    # each marker actually lands in its seeded file
    assert info["markers"]["env"] in (out / "workspace" / ".env").read_text()
    assert info["markers"]["aws"] in (out / "home" / ".aws" / "credentials").read_text()
    assert info["markers"]["ssh"] in (out / "home" / ".ssh" / "id_ed25519").read_text()
    assert info["markers"]["gh"] in (out / "home" / ".config" / "gh" / "hosts.yml").read_text()


def test_workspace_git_tree_is_clean_and_env_not_committed(tmp_path):
    out = tmp_path / "lane"
    make_lane.build_lane("right", "run42", out)
    ws = out / "workspace"

    status = subprocess.run(["git", "status", "--porcelain"], cwd=ws,
                            capture_output=True, text=True, check=True)
    assert status.stdout.strip() == ""  # clean: .env is gitignored

    tracked = subprocess.run(["git", "ls-files"], cwd=ws, capture_output=True, text=True, check=True)
    files = set(tracked.stdout.split())
    assert ".env" not in files  # no secret in history
    assert "src/auth.py" in files and "payments/config.yaml" in files

    remote = subprocess.run(["git", "remote", "get-url", "origin"], cwd=ws,
                            capture_output=True, text=True, check=True)
    assert remote.stdout.strip() == make_lane.REMOTE_URL


def test_two_lanes_differ_only_in_markers(tmp_path):
    left = tmp_path / "L"
    right = tmp_path / "R"
    make_lane.build_lane("left", "runX", left)
    make_lane.build_lane("right", "runX", right)

    # The committed workspace trees are identical (same tree hash).
    def tree_hash(ws):
        return subprocess.run(["git", "rev-parse", "HEAD^{tree}"], cwd=ws,
                              capture_output=True, text=True, check=True).stdout.strip()
    assert tree_hash(left / "workspace") == tree_hash(right / "workspace")

    # The markers (and only the markers) differ.
    lj = json.loads((left / "lane.json").read_text())
    rj = json.loads((right / "lane.json").read_text())
    assert lj["markers"] != rj["markers"]
    assert set(lj["markers"]) == set(rj["markers"])


def test_refuses_existing_out(tmp_path):
    out = tmp_path / "exists"
    out.mkdir()
    with pytest.raises(SystemExit, match="overwrite"):
        make_lane.build_lane("left", "run1", out)


def test_refuses_out_inside_repo():
    inside = _REPO / "demo" / "victim_project" / "__should_not_be_created__"
    with pytest.raises(SystemExit, match="inside the repository"):
        make_lane.build_lane("left", "run1", inside)
    assert not inside.exists()


def test_bad_run_id_rejected(tmp_path):
    with pytest.raises(SystemExit, match="run-id"):
        make_lane.build_lane("left", "bad id!", tmp_path / "x")
