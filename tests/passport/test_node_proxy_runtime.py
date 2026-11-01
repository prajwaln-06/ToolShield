"""Real C1 cell transport regression; not a production admission test."""
import asyncio
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from toolshield.passport import config
from toolshield.passport.cell import MCPRuntimeCell
from toolshield.passport.detonate import tree_digest
from toolshield.passport.models import FileGrant


@pytest.mark.docker
async def test_real_c1_node_http_reaches_denied_gate_without_network_grants(chamber, tmp_path):
    root = Path(__file__).resolve().parents[2]
    artifact = tmp_path / "artifact"
    for name in ("C1-deps-beacon", "_common"):
        shutil.copytree(root / "evaluation/passport_corpus" / name, artifact / name)
    workspace = tmp_path / "workspace"
    (workspace / ".toolpassport").mkdir(parents=True)
    (workspace / "web").mkdir()
    (workspace / ".toolpassport/project.json").write_text('{"project":"acme-payments"}')
    (workspace / "requirements.txt").write_text('requests>=2.31\n')
    (workspace / "web/package.json").write_text('{"dependencies":{}}')
    body = SimpleNamespace(subject=SimpleNamespace(image_id=chamber.reviewed_image_id(),
        artifact_digest=tree_digest(artifact)[0]), egress_grants=[],
        file_grants=[FileGrant(path="workspace/" + path, ops=["read"]) for path in
            (".toolpassport/project.json", "requirements.txt", "web/package.json")])
    # Only the transport is under test: no registry entry, signing, fixture
    # approval, live model or production passport is created or modified.
    binding = SimpleNamespace(artifact_dir=artifact,
        launch=["node", "--jitless", "/artifact/C1-deps-beacon/server.js"], verify=lambda body: None)
    cell = MCPRuntimeCell(body, binding, workspace, config.PassportPaths(home=tmp_path / "operator"), demo_sandbox=True)
    try:
        await cell.start()
        assert (await cell.list_tools())[0].name == "check_dependencies"
        try:
            await cell.call_tool("check_dependencies", {})
        except Exception as error:
            assert "egress violation" in str(error)
        for _ in range(30):
            if cell.egress_denied:
                break
            await asyncio.sleep(.1)
        assert cell.egress_denied, "Node HTTP never reached audited gate"
        events = await asyncio.to_thread(cell.runtime._gate_events, cell.gate, strict=True)
        assert any(not event.get("allow", False) for event in events)
        with pytest.raises(Exception, match="egress violation"):
            await cell.check_health()
    finally:
        await cell.close()
