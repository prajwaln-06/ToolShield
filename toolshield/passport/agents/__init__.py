"""ToolPassport examination agents (SRS §12).

A separate PassportRuntime with its own roles, settings, prompts and shared
budget. It does not modify the legacy six-role ``toolshield.team`` runtime,
its role enum or its global prompt registry (AGT-01/02).

Every agent output is untrusted advisory data. No agent can approve, sign,
issue, restore, merge or change a verdict or a passport status (BUILD-06).

Role status in this build (honest labels — see D-R2-01):
  inspector    -- configured_only (settings and prompts wired; no live model call is made yet)
  analyst      -- configured_only (settings and prompts wired; no live model call is made yet)
  warden       -- configured_only (would run only after deterministic suspension; no live call yet)
  twin         -- BLOCKED: needs MCP stdio + chamber action transport (halted supervisor)
  provocateurs -- BLOCKED: their plans are only meaningful with the Twin/MCP path
"""
