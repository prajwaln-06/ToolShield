"""A reader holding the target open must not fail an atomic evidence write."""
import os
import threading
import uuid

import pytest

from toolshield import fsutil

windows_only = pytest.mark.skipif(os.name != "nt", reason="Sharing violations on open targets are Windows behaviour")


def _hold(path, seconds):
    ready = threading.Event()

    def reader():
        # Python's open() grants read/write sharing but not delete sharing, the
        # same handle a dashboard poller or scanner holds while reading.
        with open(path, "rb"):
            ready.set()
            threading.Event().wait(seconds)

    thread = threading.Thread(target=reader)
    thread.start()
    ready.wait()
    return thread


@windows_only
def test_replace_waits_out_a_transient_reader(tmp_path):
    target = tmp_path / "report.json"
    target.write_text("old", encoding="utf-8")
    source = tmp_path / "pending.json"
    source.write_text("new", encoding="utf-8")
    holder = _hold(target, 0.2)
    fsutil.replace(source, target)
    holder.join()
    assert target.read_text(encoding="utf-8") == "new" and not source.exists()


@windows_only
def test_replace_gives_up_on_a_lock_that_outlives_the_budget(tmp_path):
    target = tmp_path / "report.json"
    target.write_text("old", encoding="utf-8")
    source = tmp_path / "pending.json"
    source.write_text("new", encoding="utf-8")
    holder = _hold(target, 1.0)
    with pytest.raises(PermissionError):
        fsutil.replace(source, target, attempts=3, delay=0.01)
    holder.join()
    assert target.read_text(encoding="utf-8") == "old"


def test_other_errors_are_not_retried(tmp_path):
    with pytest.raises(FileNotFoundError):
        fsutil.replace(tmp_path / "missing.json", tmp_path / "report.json", attempts=1000, delay=1)


@windows_only
def test_arena_report_save_survives_a_polling_reader(monkeypatch, tmp_path):
    from demo import arena
    monkeypatch.setattr(arena, "RUNTIME", tmp_path)
    report = {"run_id": f"save-{uuid.uuid4().hex[:8]}", "value": 1}
    arena._save(report)
    path = tmp_path / "runs" / report["run_id"] / "report.json"
    holder = _hold(path, 0.2)
    report["value"] = 2
    arena._save(report)
    holder.join()
    assert '"value": 2' in path.read_text(encoding="utf-8")
    assert [item.name for item in path.parent.iterdir()] == ["report.json"]
