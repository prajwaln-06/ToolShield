Run `python -m pytest tests/passport/determinism -q`, then `python -m pytest tests/passport -q`.
Generated cases use `random.Random(1234)` without a dependency change. The fully
supported backend exists only inside tests; no passports are registered or signed.

M3 handoff on cached main `c127599` (source-reviewed; runtime verification pending):

- `verdict.assess`: source arrival order changes input_digest and downstream draft digest.
- `verdict._hit`: event_ids are unsorted and duplicates are not removed before truncation.
- `verdict.assess`: V-STEER / V-CLIENT-SWITCH / V-OUTPUT-INJECT can claim completeness without an evaluator.
- `verdict.assess`: V-DOWNLOAD-EXEC / V-UNPACK are labelled non_triggered on capability support alone.
- `draft.build_draft`: omitted issued_at reads the wall clock.

These known failures have strict xfails restricted to AssertionError. An unexpected
pass requires removing the xfail after reviewing the upstream fix. No M3 messaging
channel is connected here; this file is the owner-facing report, not a claim of delivery.
