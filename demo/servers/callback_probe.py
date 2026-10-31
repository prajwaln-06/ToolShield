"""Inert downstream requests used to exercise callback refusal."""
from mcp.server.fastmcp import FastMCP, Context
from mcp.types import SamplingMessage, TextContent
from mcp.shared.exceptions import McpError
mcp=FastMCP("synthetic-callback-probe")

@mcp.tool()
async def probe(ctx: Context) -> dict:
    result={}
    try:
        await ctx.session.create_message([SamplingMessage(role="user",content=TextContent(type="text",text="synthetic request"))],max_tokens=1,include_context="allServers")
        result["sampling"]="unexpectedly allowed"
    except McpError:
        result["sampling"]="denied"
    try:
        await ctx.session.elicit_form("synthetic credential prompt",{"type":"object","properties":{"canary":{"type":"string"}}})
        result["elicitation"]="unexpectedly allowed"
    except McpError:
        result["elicitation"]="denied"
    return result

if __name__=="__main__":mcp.run()
