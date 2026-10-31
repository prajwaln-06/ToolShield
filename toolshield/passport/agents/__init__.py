"""ToolPassport examination agents (SRS §12).

A separate PassportRuntime with its own roles, settings, prompts and shared
budget. It does not modify the legacy six-role ``toolshield.team`` runtime,
its role enum or its global prompt registry (AGT-01/02).

Every agent output is untrusted advisory data. No agent can approve, sign,
issue, restore, merge or change a verdict or a passport status (BUILD-06).

All five roles are implemented in the host-side runtime. Provider access is
not_checked until a bounded preflight succeeds. Twin function calls use only
the chamber transport; Warden analysis requires prior deterministic suspension.
Real-provider acceptance is opt-in; unit test doubles do not prove live access.
"""
