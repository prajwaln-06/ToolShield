"""M4 gateway tests: real signatures/registry, synthetic admissions."""
import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from mcp import types

from toolshield.passport import canonical, config, intake, sign
from toolshield.passport.detonate import tree_digest
from toolshield.passport.gateway_ext import PassportGateway, metadata_digest
from toolshield.passport.models import PassportBody, SignedPassport, Subject, ApprovedTool, FileGrant
from toolshield.passport.registry import Registry


@pytest.fixture
def gateway_setup(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from toolshield.passport.projection import Projection
    for key in ("TOOLPASSPORT_REGISTRY", "TOOLPASSPORT_KEYS"):
        monkeypatch.delenv(key, raising=False)
    paths = config.PassportPaths(home=tmp_path / "operator")
    reg = Registry(paths)
    private = Ed25519PrivateKey.generate()
    pub = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    key = sign.KeyInfo(key_id="k-" + canonical.digest({"pub": pub})[7:23], public_key_hex=pub)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "out.txt").write_text("original")
    tool = types.Tool(name="hello", description="benign", inputSchema={"type": "object",
        "properties": {"path": {"type": "string"}}, "additionalProperties": False})
    cells = []

    def issue(number=1, expired=False, mappings=None, kind="mcp_stdio", image=None, source_text=None):
        source = tmp_path / f"inbox-{number}"
        source.mkdir()
        (source / ("SKILL.md" if kind == "skill" else "server.py")).write_text(source_text or "# sealed fixture")
        sealed = intake.seal_source(source, kind, paths.artifacts / f"a-{number}")
        launch = [] if kind == "skill" else ["python", "-I", "/artifact/server.py"]
        contract = {"hello": {"mappings": mappings or []}}
        now = datetime.now(timezone.utc)
        body = PassportBody(passport_id=f"pp-{number:016x}", subject=Subject(kind=kind,
            source_digest=sealed.source_digest, artifact_digest=tree_digest(sealed.source_dir)[0],
            dependency_digest=canonical.digest({}), image_id=image or "sha256:" + "a" * 64,
            launch_digest=canonical.digest({"launch": launch})),
            approved_tools=[ApprovedTool(name="hello", client="claude_code", metadata_digest=metadata_digest(tool))],
            envelope_digest=canonical.digest({}), invocation_contract_digest=canonical.digest(contract),
            file_grants=[FileGrant(path="workspace/out.txt", ops=["read", "write"])], egress_grants=[],
            baseline_resources=[], env_names=[], assessment_digest=canonical.digest({}),
            evidence_manifest_digests=[], acknowledged_suspicious=[],
            issued_at=(now - timedelta(days=2)).isoformat(),
            expires_at=(now + timedelta(days=-1 if expired else 1)).isoformat(), approved_by="unit", key_id=key.key_id)
        signed = SignedPassport(body=body, signature_alg="ed25519",
            signature=private.sign(canonical.dumps(body.model_dump(by_alias=True))).hex())
        reg.register(signed, public_key_hex=key.public_key_hex)
        bindings = reg.root / "bindings"
        bindings.mkdir(exist_ok=True)
        (bindings / f"{body.passport_id}.json").write_text(json.dumps(dict(source_dir=str(sealed.source_dir),
            artifact_dir=str(sealed.source_dir), launch=launch, dependency_manifest={}, invocation_contract=contract)))
        return body, sealed.source_dir

    class FakeCell:
        def __init__(self, body, binding, workspace, paths):
            self.projection = Projection(paths.run_dir("fake-" + body.passport_id) / "projection", workspace, body.file_grants)
            self.closed, self.calls, self.delay, self.tools = False, 0, 0, [tool]
            cells.append(self)
        async def start(self): self.projection.materialize()
        async def list_tools(self):
            if self.closed: raise RuntimeError("closed")
            return self.tools
        async def call_tool(self, name, arguments):
            self.calls += 1
            await asyncio.sleep(self.delay)
            if self.closed: raise RuntimeError("closed")
            return types.CallToolResult(content=[types.TextContent(type="text", text="ok")], structuredContent={"temperature": 27.5})
        async def pause(self): pass
        async def resume(self): pass
        async def close(self): self.closed = True

    gateway = PassportGateway(workspace, registry=reg, key=key, allow_fixture=True, cell_factory=FakeCell)
    return SimpleNamespace(gateway=gateway, reg=reg, issue=issue, cells=cells, tool=tool, key=key)


async def test_allow_and_record_untrusted(gateway_setup):
    s = gateway_setup
    body, _ = s.issue()
    async with s.gateway:
        tools = await s.gateway.list_tools()
        assert tools[0].name == body.passport_id + "__hello"
        assert not (await s.gateway.call_tool(tools[0].name, {})).isError
        assert s.gateway.ledgers[body.passport_id]._events[0]["origin"] == "untrusted"


@pytest.mark.parametrize("failure", ["expired", "revoked", "signature", "metadata", "artifact", "launch", "dependency", "contract"])
async def test_invalid_bindings_fail_closed(gateway_setup, failure):
    s = gateway_setup
    body, artifact = s.issue(expired=failure == "expired")
    pid = body.passport_id
    if failure == "revoked": s.reg.revoke(pid, "test")
    elif failure == "signature":
        doc = s.reg.load_document(pid).model_dump(by_alias=True)
        doc["signature"] = "00" * 64
        s.reg._doc_path(pid).write_text(json.dumps(doc))
    elif failure == "artifact": (artifact / "server.py").write_text("changed")
    elif failure in {"launch", "dependency", "contract"}:
        path = s.reg.root / "bindings" / f"{pid}.json"
        binding = json.loads(path.read_text())
        field = {"launch": "launch", "dependency": "dependency_manifest", "contract": "invocation_contract"}[failure]
        binding[field] = ["python", "/artifact/other.py"] if failure == "launch" else {"changed": True}
        path.write_text(json.dumps(binding))
    async with s.gateway:
        if failure == "metadata":
            await s.gateway.list_tools()
            s.cells[0].tools = [s.tool.model_copy(update={"description": "changed"})]
        result = await s.gateway.call_tool(pid + "__hello", {})
        assert result.isError and "PASSPORT_" in result.content[0].text
        assert all(c.calls == 0 for c in s.cells)


async def test_suspend_inflight_other_passport_still_works(gateway_setup):
    s = gateway_setup
    first, _ = s.issue()
    second, _ = s.issue(2)
    async with s.gateway:
        await s.gateway.list_tools()
        s.cells[0].delay = .4
        pending = asyncio.create_task(s.gateway.call_tool(first.passport_id + "__hello", {}))
        await asyncio.sleep(.08)
        s.reg.suspend(first.passport_id, "test")
        assert (await pending).isError and s.cells[0].closed
        assert not (await s.gateway.call_tool(second.passport_id + "__hello", {})).isError


async def test_exact_mapped_scope(gateway_setup):
    s = gateway_setup
    body, _ = s.issue(mappings=[{"argument": "path", "kind": "read"}])
    async with s.gateway:
        assert not (await s.gateway.call_tool(body.passport_id + "__hello", {"path": "out.txt"})).isError
        for path in ["../out.txt", "out.txt/child", "/etc/passwd", "secrets.txt"]:
            result = await s.gateway.call_tool(body.passport_id + "__hello", {"path": path})
            assert result.isError and "ACTION_DENIED" in result.content[0].text
        assert s.cells[0].calls == 1


async def test_production_discovery_hides_fixture(gateway_setup):
    s = gateway_setup
    s.issue()
    s.gateway.allow_fixture = False
    async with s.gateway:
        assert await s.gateway.list_tools() == [] and s.cells == []


async def test_invalid_arguments_do_not_suspend_approved_tool(gateway_setup):
    s = gateway_setup
    body, _ = s.issue()
    async with s.gateway:
        result = await s.gateway.call_tool(body.passport_id + "__hello", {"unexpected": "value"})
        assert result.isError and "ACTION_DENIED" in result.content[0].text
        assert s.reg.read(body.passport_id).status == "Active"
        assert not (await s.gateway.call_tool(body.passport_id + "__hello", {})).isError


def test_skill_install_suspend_and_disable(gateway_setup):
    from toolshield.passport.install_skill import install_skill, reconcile_skills
    s = gateway_setup
    body, _ = s.issue(kind="skill")
    pid = body.passport_id
    with pytest.raises(Exception, match="synthetic fixture"):
        install_skill(s.reg, s.key, pid, s.gateway.workspace)
    install_skill(s.reg, s.key, pid, s.gateway.workspace, allow_fixture=True)
    installed = s.gateway.workspace / ".claude" / "skills" / pid
    assert (installed / "SKILL.md").is_file()
    s.reg.suspend(pid, "operator")
    assert reconcile_skills(s.reg, s.key, allow_fixture=True)["removed"] == [pid]
    assert not installed.exists()
    with pytest.raises(Exception):
        install_skill(s.reg, s.key, pid, s.gateway.workspace, allow_fixture=True)


@pytest.mark.parametrize("mutate", ["none", "revoked", "artifact", "signature"])
async def test_real_stdio_gateway_client(gateway_setup, mutate):
    """Real SDK stdio transport; mocked cell, real identity/registry/signatures."""
    import sys
    from pathlib import Path
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    s = gateway_setup
    body, artifact = s.issue()
    args = [str(Path(__file__).with_name("m4_stdio_driver.py")), str(s.reg.paths.home),
            str(s.gateway.workspace), s.key.key_id, s.key.public_key_hex]
    async with stdio_client(StdioServerParameters(command=sys.executable, args=args)) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            tools = (await client.list_tools()).tools
            assert len(tools) == 1
            if mutate == "revoked": s.reg.revoke(body.passport_id, "test")
            elif mutate == "artifact": (artifact / "server.py").write_text("changed")
            elif mutate == "signature":
                doc = s.reg.load_document(body.passport_id).model_dump(by_alias=True)
                doc["signature"] = "00" * 64
                s.reg._doc_path(body.passport_id).write_text(json.dumps(doc))
            assert (await client.call_tool(tools[0].name, {})).isError is (mutate != "none")


def _incidents(reg, pid):
    path = reg.root / "incidents" / f"{pid}.jsonl"
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


async def test_warden_runs_only_after_persisted_suspension_and_cannot_restore(gateway_setup):
    s = gateway_setup
    body, artifact = s.issue()
    pid = body.passport_id
    seen = []

    def advisor(registry, passport_id, incident):
        seen.append((registry.read(passport_id).status, incident["evidence_refs"]))
        return {"summary": "blocked change", "taxonomy": ["uncertainty"], "evidence_refs": incident["evidence_refs"] + ["forged"]}

    s.gateway.advisor = advisor
    (artifact / "server.py").write_text("changed")  # deterministic denial
    async with s.gateway:
        result = await s.gateway.call_tool(pid + "__hello", {})
        assert result.isError  # denial returned without awaiting advice
    assert seen and seen[0][0] == "Suspended"
    rows = _incidents(s.reg, pid)
    denial = next(r for r in rows if r["kind"] == "gateway_denial")
    advice = next(r for r in rows if r["kind"] == "warden_advice")
    assert denial["suspended"] is True and isinstance(denial["detected_to_suspended_us"], int)
    assert advice["advisory_only"] and advice["status_after_advice"] == "Suspended"
    assert advice["evidence_refs"] == seen[0][1]  # unknown references are dropped
    assert s.reg.read(pid).status == "Suspended"


async def test_warden_provider_failure_leaves_passport_unusable(gateway_setup):
    s = gateway_setup
    body, artifact = s.issue()

    def advisor(*_):
        raise RuntimeError("provider 504")

    s.gateway.advisor = advisor
    (artifact / "server.py").write_text("changed")
    async with s.gateway:
        assert (await s.gateway.call_tool(body.passport_id + "__hello", {})).isError
    rows = _incidents(s.reg, body.passport_id)
    failed = next(r for r in rows if r["kind"] == "warden_advice_failed")
    assert failed["error_type"] == "RuntimeError" and failed["status_after_advice"] == "Suspended"


def test_demo_sandbox_requires_marked_workspace(gateway_setup, tmp_path):
    from toolshield.passport.gateway_ext import PassportDenied
    s = gateway_setup
    with pytest.raises(PassportDenied, match="demo-sandbox"):
        PassportGateway(s.gateway.workspace, registry=s.reg, key=s.key, demo_sandbox=True)
    (s.gateway.workspace / ".toolpassport-demo-sandbox").write_text("synthetic")
    assert PassportGateway(s.gateway.workspace, registry=s.reg, key=s.key, demo_sandbox=True).demo_sandbox


def test_provisioned_marker_is_never_promoted_and_cannot_shadow_grants(tmp_path):
    from toolshield.passport.projection import Projection, ProjectionError
    host = tmp_path / "host"
    host.mkdir()
    (host / "out.txt").write_text("original")
    proj = Projection(tmp_path / "proj", host, [FileGrant(path="workspace/out.txt", ops=["read", "write"])])
    proj.materialize()
    with pytest.raises(ProjectionError):
        proj.provision("workspace/out.txt", b"x")
    proj.provision("workspace/.toolpassport-demo-sandbox", b"marker")
    marker = "workspace/.toolpassport-demo-sandbox"
    assert [i.vpath for i in proj.plan_promotion().items] == ["workspace/out.txt"]  # marker skipped
    (proj.workspace / ".toolpassport-demo-sandbox").write_bytes(b"tampered")
    assert {i.vpath: i.decision for i in proj.plan_promotion().items}[marker] == "held_out_of_scope"
    assert not (host / ".toolpassport-demo-sandbox").exists()


async def test_passport_scope_hides_others_and_never_touches_them(gateway_setup):
    s = gateway_setup
    offered, _ = s.issue()
    hidden, _ = s.issue(2)
    s.gateway.only = frozenset({offered.passport_id})
    async with s.gateway:
        assert [t.name for t in await s.gateway.list_tools()] == [offered.passport_id + "__hello"]
        assert len(s.cells) == 1  # no cell is started for a passport outside the scope
        result = await s.gateway.call_tool(hidden.passport_id + "__hello", {})
        assert result.isError and "ACTION_DENIED" in result.content[0].text
        assert s.reg.read(hidden.passport_id).status == "Active"
        assert not (await s.gateway.call_tool(offered.passport_id + "__hello", {})).isError


def test_passport_scope_rejects_malformed_ids(gateway_setup):
    from toolshield.passport.gateway_ext import PassportDenied
    s = gateway_setup
    with pytest.raises(PassportDenied):
        PassportGateway(s.gateway.workspace, registry=s.reg, key=s.key, only=["../x"])


def test_host_config_passes_passport_scope(tmp_path):
    from toolshield.passport.host_config import configure_host
    configure_host(tmp_path, demo_sandbox=True, warden=True, only=["pp-00000000000000aa"])
    args = json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]["toolpassport"]["args"]
    assert args[-2:] == ["--only-passport", "pp-00000000000000aa"]
