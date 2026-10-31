"""Test-only synthetic gateway transport. Never used by the production CLI."""
import asyncio
import sys
from pathlib import Path
from mcp import types
from toolshield.passport.config import PassportPaths
from toolshield.passport.gateway_ext import PassportGateway, serve_gateway
from toolshield.passport.projection import Projection
from toolshield.passport.registry import Registry
from toolshield.passport.sign import KeyInfo

class TestCell:
    def __init__(self, body, binding, workspace, paths):
        self.projection = Projection(paths.run_dir("driver-" + body.passport_id) / "projection", workspace, body.file_grants)
    async def start(self): self.projection.materialize()
    async def list_tools(self):
        return [types.Tool(name="hello", description="benign", inputSchema={"type": "object",
            "properties": {"path": {"type": "string"}}, "additionalProperties": False})]
    async def call_tool(self, name, arguments):
        return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])
    async def pause(self): pass
    async def resume(self): pass
    async def close(self): pass

async def main():
    paths = PassportPaths(home=Path(sys.argv[1]))
    key = KeyInfo(key_id=sys.argv[3], public_key_hex=sys.argv[4])
    async with PassportGateway(Path(sys.argv[2]), registry=Registry(paths), key=key,
                               allow_fixture=True, cell_factory=TestCell) as gateway:
        await serve_gateway(gateway)

if __name__ == "__main__": asyncio.run(main())
