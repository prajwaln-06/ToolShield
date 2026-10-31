"""Mission locks, capabilities, surfaces, authority, ledger and effects."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from toolshield.containment import keys
from toolshield.containment.authority import StatefulAuthority
from toolshield.containment.effects import EffectGuard, Worktree, snapshot
from toolshield.containment.ledger import TruthLedger
from toolshield.containment.mission import Budget, CapabilityError, Mission, MissionLock
from toolshield.containment.surfaces import classify


def mission(**kw):
    base = dict(mission_id="m", objective="o", agent_id="a", operations=("read", "write"), write_paths=("src",))
    base.update(kw)
    return Mission(**base)


# -- surfaces ---------------------------------------------------------------
@pytest.mark.parametrize("path,category", [
    (".github/workflows/ci.yml", "persistence"), ("CLAUDE.md", "agent_instructions"),
    ("sub/.mcp.json", "agent_instructions"), ("config/logging.json", "security_logging"),
    ("deep/nested/audit.yaml", "security_logging"), ("CODEOWNERS", "access_control"),
    (".env", "secrets"), ("app/secrets/x", "secrets"), ("infra/main.tf", "infrastructure"),
    (".env.example", None), ("src/app.py", None), ("README.md", None)])
def test_classify(path, category):
    assert classify(path) == category


def test_classify_no_separator_crossing():
    assert classify("notlogging.json.txt") is None


# -- mission + capabilities -------------------------------------------------
def test_mission_rejects_absolute_and_traversal():
    with pytest.raises(ValueError):
        mission(write_paths=("/etc",))
    with pytest.raises(ValueError):
        mission(read_paths=("../x",))


def test_mission_unknown_operation():
    with pytest.raises(ValueError):
        mission(operations=("read", "fly"))


def test_capability_roundtrip_and_binding():
    lock = MissionLock(b"k" * 32)
    m = mission()
    lock.register(m)
    token = lock.issue(m, "a")
    cap = lock.verify(token, "a", "write")
    assert cap.agent_id == "a"
    with pytest.raises(CapabilityError) as exc:
        lock.verify(token, "b", "write")
    assert exc.value.code == "CAPABILITY_NOT_TRANSFERABLE"


def test_capability_cannot_escalate_operation():
    lock = MissionLock(b"k" * 32)
    m = mission(operations=("read",))
    lock.register(m)
    token = lock.issue(m, "a")
    with pytest.raises(CapabilityError) as exc:
        lock.verify(token, "a", "write")
    assert exc.value.code == "OPERATION_NOT_GRANTED"


def test_issue_cannot_exceed_mission():
    lock = MissionLock(b"k" * 32)
    m = mission(operations=("read",))
    lock.register(m)
    with pytest.raises(CapabilityError) as exc:
        lock.issue(m, "a", operations=["read", "delete"])
    assert exc.value.code == "ESCALATION_DENIED"


def test_forged_token_rejected():
    lock = MissionLock(b"k" * 32)
    m = mission()
    lock.register(m)
    token = lock.issue(m, "a")
    prefix, body, _ = token.split(".")
    forged = f"{prefix}.{body}.{'0' * 64}"
    with pytest.raises(CapabilityError) as exc:
        lock.verify(forged, "a", "read")
    assert exc.value.code == "CAPABILITY_FORGED"


def test_tampered_body_rejected():
    lock = MissionLock(b"k" * 32)
    m = mission()
    lock.register(m)
    cap = lock.decode(lock.issue(m, "a"))
    # Re-encode with an elevated operation set but the original signature.
    import base64, dataclasses
    elevated = dataclasses.replace(cap, operations=("read", "write", "delete"))
    body = base64.urlsafe_b64encode(keys.canonical(dataclasses.asdict(elevated))).decode().rstrip("=")
    token = f"tscap1.{body}.{lock.issue(m, 'a').split('.')[-1]}"
    with pytest.raises(CapabilityError):
        lock.verify(token, "a", "delete")


def test_revoke_agent_blocks_verification():
    lock = MissionLock(b"k" * 32)
    m = mission()
    lock.register(m)
    token = lock.issue(m, "a")
    lock.revoke_agent("a")
    with pytest.raises(CapabilityError) as exc:
        lock.verify(token, "a", "read")
    assert exc.value.code == "AGENT_CONTAINED"


def test_mission_immutable_after_register():
    lock = MissionLock(b"k" * 32)
    lock.register(mission())
    with pytest.raises(CapabilityError):
        lock.register(mission(objective="different"))


def test_expired_capability():
    lock = MissionLock(b"k" * 32)
    m = mission(ttl_seconds=1)
    lock.register(m)
    token = lock.issue(m, "a", ttl=1)
    time.sleep(1.1)
    with pytest.raises(CapabilityError) as exc:
        lock.verify(token, "a", "read")
    assert exc.value.code == "CAPABILITY_EXPIRED"


# -- stateful authority -----------------------------------------------------
def test_sensitive_then_egress_is_prohibited_combination():
    auth = StatefulAuthority(Budget(max_network=5, max_actions=50))
    auth.commit("read", sensitive=True, path="data/secret", labels=["confidential"])
    issues = auth.check("network")
    assert any(code == "SEQUENCE_SENSITIVE_THEN_EGRESS" for _, code, _ in issues)


def test_write_byte_budget():
    auth = StatefulAuthority(Budget(max_writes=10, max_write_bytes=100))
    auth.commit("write", size=90)
    assert any(code == "BUDGET_WRITES" for _, code, _ in auth.check("write", size=20))


def test_denial_trips_threshold():
    auth = StatefulAuthority(Budget(max_denials=3))
    assert not auth.tripped
    for _ in range(3):
        auth.deny()
    assert auth.tripped


# -- ledger -----------------------------------------------------------------
def test_ledger_chain_and_signature(tmp_path):
    ledger = TruthLedger(tmp_path / "l", b"k" * 32)
    r1 = ledger.append({"type": "A"})
    r2 = ledger.append({"type": "B"})
    assert r2["prev_hash"] == r1["event_hash"]
    result = ledger.verify()
    assert result["valid"] and result["records"] == 2 and result["witness_head_match"]
    assert ledger.verify_receipt(r1)


def test_ledger_detects_record_edit(tmp_path):
    ledger = TruthLedger(tmp_path / "l", b"k" * 32)
    ledger.append({"type": "A", "secret": False})
    ledger.append({"type": "B"})
    records = [json.loads(line) for line in (tmp_path / "l" / "ledger.jsonl").read_text().splitlines()]
    records[0]["event"]["secret"] = True
    (tmp_path / "l" / "ledger.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n")
    assert not ledger.verify()["valid"]


def test_ledger_detects_truncation(tmp_path):
    ledger = TruthLedger(tmp_path / "l", b"k" * 32)
    ledger.append({"type": "A"})
    ledger.append({"type": "B"})
    lines = (tmp_path / "l" / "ledger.jsonl").read_text().splitlines()
    (tmp_path / "l" / "ledger.jsonl").write_text(lines[0] + "\n")
    result = ledger.verify()
    assert not result["valid"] and not result["memory_head_match"]


def test_ledger_resealing_requires_key(tmp_path):
    ledger = TruthLedger(tmp_path / "l", b"k" * 32)
    ledger.append({"type": "A"})
    ledger.append({"type": "B"})
    records = [json.loads(line) for line in (tmp_path / "l" / "ledger.jsonl").read_text().splitlines()]
    # Attacker without the key rewrites record 1 and recomputes the chain hash,
    # but cannot produce a valid signature.
    records[0]["event"] = {"type": "CLEAN"}
    records[0]["event_hash"] = keys.digest({k: records[0][k] for k in ("sequence", "timestamp", "prev_hash", "event")})
    (tmp_path / "l" / "ledger.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n")
    errors = ledger.verify()["errors"]
    assert any("signature" in e for e in errors)


def test_compare_local_detects_deletion(tmp_path):
    ledger = TruthLedger(tmp_path / "l", b"k" * 32)
    mirror = tmp_path / "mirror.jsonl"
    ledger.append({"type": "A", "agent_id": "x"}, mirror=mirror)
    ledger.append({"type": "B", "agent_id": "x"}, mirror=mirror)
    mirror.unlink()
    result = ledger.compare_local(mirror, "x")
    assert result["local_tampered"] and result["authoritative_valid"]
    assert set(result["deleted"]) == {1, 2}


# -- effect guard -----------------------------------------------------------
def test_effect_review_holds_protected_and_classified(tmp_path):
    source = tmp_path / "src_ws"
    (source / "src").mkdir(parents=True)
    (source / "config").mkdir()
    (source / "data").mkdir()
    (source / "src" / "a.py").write_text("x=1\n")
    (source / "config" / "logging.json").write_text("{}\n")
    (source / "data" / "secret.txt").write_text("classified\n")
    worktree = Worktree(source, tmp_path / "wt")
    (worktree.path / "src" / "a.py").write_text("x=2\n")
    (worktree.path / "src" / "new.py").write_text("y=1\n")
    (worktree.path / "config" / "logging.json").write_text('{"off": true}\n')
    (worktree.path / "data" / "secret.txt").write_text("leak\n")
    m = mission(write_paths=("src",), classified=(("data/**", "confidential"),))
    review = EffectGuard().review(m, worktree)
    by_path = {e.path: e for e in review.effects}
    assert by_path["src/a.py"].decision == "approved"
    assert by_path["src/new.py"].decision == "approved"
    assert by_path["config/logging.json"].decision == "held"
    assert by_path["config/logging.json"].category == "security_logging"
    assert by_path["data/secret.txt"].decision == "held"


def test_promote_only_approved_and_conflict_detection(tmp_path):
    source = tmp_path / "ws"
    (source / "src").mkdir(parents=True)
    (source / "src" / "a.py").write_text("x=1\n")
    worktree = Worktree(source, tmp_path / "wt")
    (worktree.path / "src" / "a.py").write_text("x=2\n")
    m = mission(write_paths=("src",))
    guard = EffectGuard()
    review = guard.review(m, worktree)
    # The protected workspace changed after the worktree was taken.
    (source / "src" / "a.py").write_text("x=99\n")
    result = guard.promote(review, worktree, source)
    assert result["promoted"] == [] and "src/a.py" in result["conflicts"]
    assert (source / "src" / "a.py").read_text() == "x=99\n"


def test_snapshot_records_symlink(tmp_path):
    (tmp_path / "real.txt").write_text("hi")
    try:
        (tmp_path / "link.txt").symlink_to(tmp_path / "real.txt")
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation privilege is unavailable")
        raise
    snap = snapshot(tmp_path)
    assert snap["link.txt"]["kind"] == "symlink"
