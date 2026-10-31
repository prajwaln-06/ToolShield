import json
from concurrent.futures import ThreadPoolExecutor

from toolshield.observability.chain import append_record, verify_chain


def test_chain_detects_edit_removal_and_retained_head_truncation(tmp_path):
    path = tmp_path / "events.jsonl"
    records = [append_record(path, {"type": "ALLOW", "i": i}) for i in range(3)]
    head = records[-1]["event_hash"]
    assert verify_chain(path, head)["fully_sealed"]
    original = path.read_text()
    lines = original.splitlines()
    record = json.loads(lines[0])
    record["type"] = "DENY"
    path.write_text(json.dumps(record) + "\n" + "\n".join(lines[1:]) + "\n")
    assert not verify_chain(path)["valid"]
    path.write_text(lines[0] + "\n" + lines[2] + "\n")
    assert not verify_chain(path)["valid"]
    path.write_text("\n".join(lines[:2]) + "\n")
    assert verify_chain(path)["valid"]  # external head is required to detect suffix truncation
    assert not verify_chain(path, head)["valid"]


def test_append_serialization_and_legacy_visibility(tmp_path):
    path = tmp_path / "events.jsonl"
    path.write_text('{"old":true}\n')
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda i: append_record(path, {"i": i}), range(20)))
    result = verify_chain(path)
    assert result["valid"] and result["sealed_records"] == 20
    assert result["legacy_records"] == 1 and not result["fully_sealed"]
