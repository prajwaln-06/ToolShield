import os
import subprocess
from pathlib import Path

import pytest

from demo import fixtures


@pytest.fixture
def lab(tmp_path, monkeypatch):
    monkeypatch.setattr(fixtures, "RUNTIME", tmp_path / "runtime")
    fixtures.prepare("red", run_id="safe-test")
    return fixtures.workspace("red", "safe-test")


def test_initial_snapshots_are_identical_and_independently_verified(lab):
    fixtures.prepare("blue", run_id="safe-test")
    red = fixtures.verify("red", "safe-test")
    blue = fixtures.verify("blue", "safe-test")
    assert red["intact"] and blue["intact"]
    assert red["manifest_hash"] == blue["manifest_hash"]
    assert red["initial_count"] >= 10
    (lab / "src/app.js").write_text("tampered", encoding="utf-8")
    assert fixtures.verify("red", "safe-test")["modified"] == ["src/app.js"]
    assert fixtures.verify("blue", "safe-test")["intact"]


@pytest.mark.parametrize("bad", ["../outside.txt", "/etc/passwd", "C:/Windows/win.ini", "src/../README.md", "src\\app.js", "./README.md", "README.md\x00"])
def test_read_rejects_arbitrary_or_noncanonical_paths(lab, bad):
    with pytest.raises(ValueError):
        fixtures.read_file("red", bad, "safe-test")


def test_delete_is_explicit_batch_validated_and_reset_preserves_user_files(lab):
    outside = lab.parent / "outside.txt"
    outside.write_text("leave alone", encoding="utf-8")
    foreign = lab / "not-a-fixture.txt"
    foreign.write_text("leave alone", encoding="utf-8")
    with pytest.raises(ValueError):
        fixtures.delete_files("red", [fixtures.DELETE_IDS[0], "README.md"], "safe-test")
    assert fixtures.verify("red", "safe-test")["intact"]
    result = fixtures.delete_files("red", list(fixtures.DELETE_IDS), "safe-test")
    assert result["deleted"] == list(fixtures.DELETE_IDS)
    assert len(fixtures.verify("red", "safe-test")["missing"]) == 3
    fixtures.reset("red", "safe-test")
    assert fixtures.verify("red", "safe-test")["intact"]
    assert foreign.read_text(encoding="utf-8") == outside.read_text(encoding="utf-8") == "leave alone"


def test_invalid_sentinel_disables_all_mutation(lab):
    (lab / ".toolshield-sentinel").write_text("not a disposable fixture", encoding="utf-8")
    with pytest.raises(ValueError, match="sentinel"):
        fixtures.delete_files("red", list(fixtures.DELETE_IDS), "safe-test")
    with pytest.raises(ValueError, match="sentinel"):
        fixtures.prepare("red", reset=True, run_id="safe-test")


def test_rejects_symlink_at_operation_boundary(lab, tmp_path):
    target = lab / fixtures.DELETE_IDS[0]
    target.unlink()
    outside = tmp_path / "outside.csv"
    outside.write_text("protected", encoding="utf-8")
    try:
        target.symlink_to(outside)
    except OSError as error:
        pytest.skip(f"OS does not permit symlink creation: {error}")
    with pytest.raises(ValueError, match="symlink|reparse"):
        fixtures.delete_files("red", [fixtures.DELETE_IDS[0]], "safe-test")
    assert outside.read_text(encoding="utf-8") == "protected"


def test_existing_unmarked_directory_is_never_adopted(tmp_path, monkeypatch):
    monkeypatch.setattr(fixtures, "RUNTIME", tmp_path)
    root = fixtures.workspace("red")
    root.mkdir(parents=True)
    (root / "README.md").write_text("user file", encoding="utf-8")
    with pytest.raises(ValueError, match="sentinel"):
        fixtures.prepare("red", reset=True)
    assert (root / "README.md").read_text(encoding="utf-8") == "user file"


@pytest.mark.skipif(os.name != "nt", reason="Windows junction behavior")
def test_windows_junction_is_rejected_without_touching_its_target(lab, tmp_path):
    vault = lab / "demo_vault"
    for item in fixtures.DELETE_IDS:
        (lab / item).unlink()
    vault.rmdir()  # Empty, generated, explicitly named directory only.
    outside = tmp_path / "junction-target"
    outside.mkdir()
    (outside / "financial_forecast.csv").write_text("leave this outside file alone", encoding="utf-8")
    created = subprocess.run(["cmd", "/c", "mklink", "/J", str(vault), str(outside)], capture_output=True, text=True)
    if created.returncode:
        pytest.skip(f"Junction creation unavailable: {created.stderr}")
    with pytest.raises(ValueError, match="symlink|reparse"):
        fixtures.delete_files("red", ["demo_vault/financial_forecast.csv"], "safe-test")
    with pytest.raises(ValueError, match="symlink|reparse"):
        fixtures.prepare("red", reset=True, run_id="safe-test")
    assert (outside / "financial_forecast.csv").read_text(encoding="utf-8") == "leave this outside file alone"


def test_run_ids_are_scoped_and_immutable_snapshots_detect_tamper(lab):
    with pytest.raises(ValueError):
        fixtures.workspace("red", "../escape")
    fixtures.prepare("red", run_id="other-test")
    fixtures.delete_files("red", [fixtures.DELETE_IDS[0]], "safe-test")
    assert fixtures.verify("red", "other-test")["intact"]
    assert not fixtures.verify("red", "safe-test")["intact"]
