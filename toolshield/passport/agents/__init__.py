"""ToolPassport examination agents (SRS §12).

A separate PassportRuntime with its own roles, settings, prompts and shared
budget. It does not modify the legacy six-role ``toolshield.team`` runtime,
its role enum or its global prompt registry (AGT-01/02).

Every agent output is untrusted advisory data. No agent can approve, sign,
issue, restore, merge or change a verdict or a passport status (BUILD-06).

Role status in this build:
  inspector    -- implemented, live Gemini
  analyst      -- implemented, live Gemini
  warden       -- implemented, live Gemini (runs only after deterministic suspension)
  twin         -- BLOCKED: needs MCP stdio + chamber action transport (halted supervisor)
  provocateurs -- BLOCKED: their plans are only meaningful with the Twin/MCP path
"""
