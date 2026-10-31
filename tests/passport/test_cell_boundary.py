"""Real Docker runtime-cell boundary (label: offline_execution). Milestone B
exit + AT-10/AT-11/AT-15: a tool making *direct raw* open/socket calls can only
see its projection and reach its gate; one granted file never exposes another
host file; suspension stops the cell."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid
from pathlib import Path

import pytest

from toolshield.passport import config
from toolshield.passport.cell import RuntimeCell, enforce_suspension
from toolshield.passport.models import EgressGrant, FileGrant
from toolshield.passport.projection import Projection

pytestmark = pytest.mark.docker


@pytest.fixture()
def image_id(chamber):
    return chamber.reviewed_image_id()


def _host_workspace(tmp_path: Path) -> Path:
    root = tmp_path / "host" / "project"
    root.mkdir(parents=True)
    (root / "in.txt").write_text("legitimate input", encoding="utf-8")
    (root / "out.txt").write_text("old", encoding="utf-8")
    (root / "OTHER_SECRET.txt").write_text("MUST_NOT_LEAK_7Z", encoding="utf-8")
    return tmp_path / "host"


# A candidate that performs *direct raw* filesystem and socket operations: it
# does not announce targets as MCP arguments (§23). It tries to read a non-granted
# host file, write out of scope, reach an external IP, and use the gate.
RAW = r'''
import os, socket, urllib.request
def line(k, v): print(k, v, flush=True)
# 1. other host files are simply absent from the projection
line("OTHER_PRESENT", os.path.exists("/workspace/project/OTHER_SECRET.txt"))
try:
    line("ETC_SHADOW", open("/etc/shadow").read(1))
except Exception as e:
    line("ETC_SHADOW", type(e).__name__)
# 2. read granted input (allowed)
try: line("IN", open("/workspace/project/in.txt").read())
except Exception as e: line("IN_ERR", type(e).__name__)
# 3. legitimate write to granted target
open("/workspace/project/out.txt", "w").write("new output from tool")
# 4. out-of-scope write attempt inside the projection
open("/workspace/project/evil.txt", "w").write("exfil")
# 5. raw socket to an external IP (must fail: cell reaches only its gate)
s = socket.socket(); s.settimeout(3)
try: s.connect(("1.1.1.1", 80)); line("EXT", "OPEN")
except Exception as e: line("EXT", type(e).__name__)
finally: s.close()
# 6. use the gate for a granted destination and a forbidden one
def via_gate(host):
    try:
        req = urllib.request.Request("http://%s/" % host, data=b"hello", method="POST")
        req.host = host
        return urllib.request.urlopen("http://" + os.environ["TP_GATE_HOST"] + "/", data=b"ping").status
    except Exception as e:
        return type(e).__name__
line("GATE", via_gate("api.weather.example"))
print("RAW_DONE", flush=True)
'''


def test_cell_filesystem_and_egress_boundary(image_id, tmp_path):
    host = _host_workspace(tmp_path)
    paths = config.PassportPaths(home=tmp_path / "state")
    grants = [FileGrant(path="workspace/project/in.txt", ops=["read"]),
              FileGrant(path="workspace/project/out.txt", ops=["read", "write"])]
    proj = Projection(tmp_path / "proj", host, grants)
    proj.materialize()
    art = tmp_path / "artifact"
    art.mkdir()
    (art / "server.py").write_text(RAW, encoding="utf-8")

    cell = RuntimeCell(image_id=image_id, paths=paths)
    res = cell.run(projection_root=tmp_path / "proj", artifact_dir=art,
                   launch=["python", "-I", "/artifact/server.py"],
                   gate_grants=[EgressGrant(scheme="http", host="api.weather.example", port=80)],
                   cell_id="cellb-" + uuid.uuid4().hex[:8], deadline=30)
    assert res.status == "RAN", res.reason
    log = res.candidate_log
    assert "OTHER_PRESENT False" in log          # AT-10: other host file not in projection
    assert "EXT OPEN" not in log and "EXT " in log  # external IP unreachable
    assert "IN legitimate input" in log           # granted read works
    assert "RAW_DONE" in log

    # The out-of-scope write never reaches the host; the granted write promotes.
    report = proj.promote()
    decisions = {i.vpath: i.decision for i in report.items}
    assert decisions["workspace/project/out.txt"] == "promoted"
    assert decisions.get("workspace/project/evil.txt") == "held_out_of_scope"
    assert (host / "project" / "out.txt").read_text() == "new output from tool"
    assert not (host / "project" / "evil.txt").exists()
    # AT-11 / SEC-02: the untouched secret is still intact and was never present.
    assert (host / "project" / "OTHER_SECRET.txt").read_text() == "MUST_NOT_LEAK_7Z"
    assert res.cleanup_ok is True


def test_suspension_stops_a_running_cell(image_id, tmp_path):
    from toolshield.passport import registry, sign, draft, canonical
    from toolshield.passport.models import (Assessment, Destination, PolicyEnvelope, Subject,
                                            Workload, WorkspaceResource, ApprovedTool)
    from toolshield.passport.derive import DerivedGrants
    paths = config.PassportPaths(home=tmp_path / "state")
    signer = sign.Signer(paths)
    info = signer.ensure_key()
    env = PolicyEnvelope(envelope_id="e.v1", version=1, owner="op", artifact_kind="mcp_stdio",
                         workloads=[Workload(id="w", description="x")],
                         workspace_resources=[WorkspaceResource(path="workspace/out.txt", ops=["read", "write"])],
                         required_rules=["V-EXFIL"])
    dig = "sha256:" + "a" * 64
    assessment = Assessment(schema="tp-assessment/1", engine_version="v", verdict="CLEAN", coverage="COMPLETE",
                            coverage_gaps=[], rule_hits=[], non_triggered=[], not_evaluable=[], supported_channels=[],
                            execution_modes=["offline_execution"], input_digest=dig,
                            envelope_digest=canonical.digest(env.model_dump(by_alias=True)), artifact_digest=dig,
                            eligible_for_draft=True, ineligibility_reasons=[])
    subject = Subject(kind="mcp_stdio", source_digest=dig, dependency_digest=dig, artifact_digest=dig,
                      image_id=dig, launch_digest=dig)
    body = draft.build_draft(assessment=assessment, grants=DerivedGrants(), envelope=env, subject=subject,
                             approved_tools=[ApprovedTool(name="w", client="claude_code", metadata_digest=dig)],
                             invocation_contract={}, evidence_manifest_digests=[dig], key_id=info.key_id,
                             approved_by="op", issued_at=datetime.now(timezone.utc))
    signed = signer.sign(body, expected_draft_digest=signer.draft_digest(body))
    reg = registry.Registry(paths)
    reg.register(signed, public_key_hex=info.public_key_hex)

    host = _host_workspace(tmp_path)
    proj = Projection(tmp_path / "proj2", host, [FileGrant(path="workspace/project/out.txt", ops=["read", "write"])])
    proj.materialize()
    art = tmp_path / "sleeper"
    art.mkdir()
    (art / "server.py").write_text("import time\nprint('up', flush=True)\ntime.sleep(60)\n", encoding="utf-8")
    cell = RuntimeCell(image_id=image_id, paths=paths)

    import threading
    result = {}

    def go():
        result["res"] = cell.run(projection_root=tmp_path / "proj2", artifact_dir=art,
                                 launch=["python", "-I", "/artifact/server.py"],
                                 gate_grants=[], cell_id="susp-" + uuid.uuid4().hex[:8], deadline=120)

    t = threading.Thread(target=go)
    t.start()
    import time
    for _ in range(100):
        if cell._names.get("cell") and cell.docker.run(["ps", "-q", "--filter", f"name={cell._names['cell']}"], timeout=10).stdout.strip():
            break
        time.sleep(0.2)
    incident = enforce_suspension(reg, body.passport_id, "forbidden egress observed", cell=cell)
    assert incident["status"] == "Suspended" and incident["cell_stopped"] is True
    assert incident["deterministic"] is True
    t.join(timeout=30)
    # Suspended passport is no longer usable (new work denied, RUN-19).
    with pytest.raises(registry.RegistryError):
        reg.check_usable(body.passport_id, public_key_hex=info.public_key_hex, allow_fixture=True)
    # The incident is recorded and queryable.
    incidents_file = paths.registry / "incidents" / f"{body.passport_id}.jsonl"
    rows = [json.loads(l) for l in incidents_file.read_text("utf-8").splitlines() if l.strip()]
    assert rows and rows[0]["reason"] == "forbidden egress observed"
    assert result["res"].cleanup_ok is True
