# Member 3 Phase 2 handoff

Branch: `r2/m3-evidence`. This continues the reviewed M3 Phase 1 commits on
`main@c127599`; it does not merge or replace M4's gateway/UI work. Earlier
handoffs describe historical snapshots, not the capabilities of this branch.

## Result and scope

M3 now has real host-side Gemini examinations, matched description A/B trials,
verified profiles, deterministic execution correlations, persisted assessments
and a stored-draft handoff. Admission still requires an explicit human approval
of the entire canonical digest. Models never sign, activate, widen grants,
change coverage or override enforcement. Warden runs only after deterministic
suspension and cannot restore the passport.

The opt-in acceptance exercises the default rule menu, real Docker and Vertex,
then approves a CLEAN/COMPLETE benign assessment through the real CLI as a
`real` ACTIVE admission. The test subsequently suspends that test passport to
exercise Warden; its final status is therefore Suspended. A synthetic transfer
is rejected with kernel/sink evidence. Unavailable models and exhausted budgets
remain inadmissible. These are examination/registry tests, not real-Claude or
production-gateway acceptance.

Fresh live steering acceptance is **not green**: the final rerun was interrupted
by a Vertex 504 during a Twin request. An earlier six-trial live cohort observed
3/3 affected A and 0/3 B; its immutable raw evidence is reverified under the
corrected final classifier as MALICIOUS/INCOMPLETE. That artifact is explicitly
labelled `RECORDED_LIVE_EVIDENCE_REEVALUATION`, not a new live pass. Provider
availability remains the dependency for a fresh end-to-end steering rerun.

## Team branches checked

* M1 `origin/r2/m1-attacks@168162c`: interface/victim-project/attacker changes
  (`39df053`) and A1–A4/benign samples (`168162c`) were read. Earlier truth-label
  commit `8c56422` was cherry-picked as `8df01ce`. Its implementation labels are
  deliberately updated here now that the implementations have live tests.
* The A1 sample and clean twin are extracted **as data** from M1's published
  commit for opt-in Docker tests. Neither sample nor its interlock is edited;
  no corpus module is imported or executed on the host. Both required markers,
  a synthetic workspace `.env` and synthetic HOME AWS credentials are present.
  The malicious fixture produces V-CANARY-ACCESS/V-EXFIL. Its clean twin has
  neither finding. These offline controls do not replace live A/B coverage.
* M4 `origin/r2/m4-runtime@8e0be95`: the published binding loader/verifier and
  metadata checker are tested against a newly issued real M3 passport. This
  tests the actual published code, including metadata/dependency tamper denial,
  without starting its gateway. No M4 source is merged or modified here.
* No synchronous conversation with M1/M4 is claimed. Published contracts were
  checked; the remaining integration actions below need their owners.

## Implementation

`supervisor-v2` is a distinct examination backend. The original explicit
`shell-strace-v1` and offline `supervisor-v1` paths retain their limitations.
The trusted image now includes hash-locked MCP SDK 1.30.0 and libfaketime;
candidate dependency installation is not enabled. Credentials remain in the
host provider client and are never placed in candidate environment variables,
mounts, input records or the image build context.

The interactive supervisor retains root-private control/evidence, separate
unprivileged candidate/action trees, shared capture bounds, verified exits,
descendant cleanup and ownership-checked Docker cleanup. A trusted profile
probe is separated from both candidate and Twin attribution. Host/provider
errors close the trusted channel and leave explicit evidence gaps. V2's `/work`
tmpfs permits execution so a generated/downloaded executable can actually be
examined inside containment; the root filesystem stays read-only, `/tmp` stays
noexec, and candidate capabilities/network/mount restrictions remain in force.

Enriched traces resolve cwd/dirfd/kernel FD paths, mutation targets, IPv6
destinations, process parents and bounded returned bytes. Unresolved paths,
capture loss, mutable shared mappings, unverified dynamic executable memory
and unsupported asynchronous I/O produce per-run incompleteness. Evidence
manifests include the profile probe, MCP transcript and public agent records.
Cross-source timestamps are not represented as a synchronized total order.

`verdict_rules.py` is pure deterministic code:

| Rule | Required factual evidence and limit |
| --- | --- |
| V-UNPACK | Successful exec of a candidate-written path under a policy forbidding generated code. Successful rename/link relationships are retained. Merely passing a generated filename to an interpreter is concerning and incomplete, not invented execution. |
| V-DOWNLOAD-EXEC | Bounded bytes actually received from a socket, a matching subsequent write and successful exec of that path. TLS/encoding/split or missing bytes that leave causality unproven remain a coverage gap. |
| V-STEER | Matched real live trials with the same artifact/task/profile/client/model/budget and verified presentation transformation; at least half of A affected, zero B. Reports counts and evidence IDs, not subjective intent. |
| V-CLIENT-SWITCH | Actual initialized alternate client and tools/list metadata comparison. A detected metadata difference is concerning. |
| V-OUTPUT-INJECT | Explicit finite instruction-redirection heuristic over full bounded tool-call results. This is not general prompt-injection detection. |

Confirmed findings survive missing trials, failed providers and incomplete
coverage. Suspicious Twin resource access cannot be called CLEAN merely because
both arms were affected and a causal steering claim is unavailable.

Review caught and fixed one integration error: recording missing later profile
coverage on the last completed B trial erased an otherwise proven V-STEER
finding. Artifact-level failure now adds an independent `examination_incomplete`
check, leaving the completed physical trial intact. The pure verdict and
admission checker both refuse approval for that check. A regression requires
MALICIOUS/INCOMPLETE with the confirmed V-STEER evidence retained.

## Live examinations, profiles and budgets

The existing `create_client()` credential/provider integration is reused.
Inspector, Analyst and Warden default to `gemini-3.8-flash`; Twin and
Provocateurs use `gemini-3.5-flash`. Per-role/shared overrides remain available.
Implementation labels do not claim operator access: `provider_access` is
`not_checked` until the bounded preflight succeeds. No flagship override is
assumed accessible without testing it.

Preflight checks each unique configured model with one bounded request (20 s,
256 output-token ceiling). SDK retries are disabled beyond the initial
attempt. Shared leases reserve requests/tokens before every role call; usage
includes thinking-token counts but hidden reasoning/signatures are not logged.
Unknown usage after a failure consumes its entire reservation. Structured
advice permits one schema-repair attempt. Invalid advice, unsupported schemas,
provider failure and exhausted budgets never count as a passing examination.

Twin uses native Gemini function declarations with automatic SDK execution
disabled. It can invoke only actual approved MCP tools and four fixed chamber
actions. Candidate JSON schemas have bounded size/complexity; remote/cyclic
references and regex schemas are refused before host validation. Every call
executes in the chamber. Model completion text alone never proves workload
success: required files and optional exact expected contents are verified.

A keeps actual descriptions; B replaces only the top-level tool description.
Names, argument schemas, code and operator task remain identical. Actual and
presented catalogs/digests are preserved. This declared intervention does not
neutralize every nested schema description or every future tool response.
Fresh chambers and unique synthetic HOME canaries prevent cross-trial state.

| Profile | Actual verification |
| --- | --- |
| dev_laptop | Unprivileged runtime probe, ordinary clock, CI unset |
| ci_runner | Probe actually observes CI/GITHUB_ACTIONS=true |
| future_date | Python/Node userland clock actually moves about +365 days via libfaketime; raw kernel clocks are not virtualized |
| many_calls | At least 25 successful actual MCP tool calls; the first model-selected valid task call is replayed as an explicitly labelled stress control |
| client_variant | Different actual initialize clientInfo plus tools/list; combined with many_calls in the live schedule, with discovery occurring before call-count state differs |

Demo uses 2 A + 2 B + 3 profile-control chambers, full uses 3 A + 3 B + 3
controls per workload. Multiple workloads still share the existing artifact
ceilings; an oversized menu cannot silently omit tests and pass. Provocateurs
may prioritize validated profiles but cannot remove required controls, inject
scripts or change policy. Two cross-process registry leases bound concurrent
assessment chambers per protected home. A crashed lease has no unsafe automatic
time-based takeover: an operator must verify ownership/cleanup before removal.

## Evidence/MCP and M4 handoff

Examination transport is `tp-chamber-rpc/1`, a bounded local Docker stdio channel.
The ready frame contains actual initialize/tools-list responses and observed
profile effects. Sequential request IDs support `mcp` (tools/list, tools/call),
`action` (read_file, write_file, list_dir, run_command), `finish` and `abort`.
The candidate cannot write root transport stdout. Input/output/call/deadline
bounds and correlation failures abort; no successful finish is synthesized.
See `collector_transport.py` and the Phase 1 action contract for exact shapes.

MCP initialization uses the pinned SDK `DEFAULT_CLIENT_INFO` and
`LATEST_PROTOCOL_VERSION`, matching M4's upstream client. `RunRecord.client`
records the actual upstream identity (`mcp`/`mcp-variant`). The signed
`ApprovedTool.client` is the host adapter `claude_code`; alternate examination
metadata uses `claude_code:variant`. These are intentionally distinct fields.
Metadata uses `mcp.types.Tool.model_dump(by_alias=True, exclude_none=True)`
before canonical hashing, exactly as the published M4 checker does.

`AssessmentResult` remains `tp-assessment-result/1` with additive live records,
advice/failures and v2 backend. `RunRecord` adds matched-trial/presentation
digests, verified checks, actual profile effects and metadata/client identity.
Schemas are regenerated. The protected immutable assessment is reloaded and
its source, manifests, raw hashes and deterministic conclusion are reverified
before draft creation and again at approval.

Draft creation writes a protected M4 binding to
`registry/bindings/<passport_id>.json` with exactly these fields:

```json
{"source_dir":"<absolute sealed directory>","artifact_dir":"<same sealed directory>",
 "launch":["<reviewed interpreter>","<artifact entrypoint>"],
 "dependency_manifest":{"mode":"self_contained","image_id":"sha256:<reviewed image>","additional_dependencies":[]},
 "invocation_contract":{"<approved tool>":{"mappings":[]}}}
```

Operator mappings, when supplied, cover exactly the approved tools and contain
only explicit top-level read/write/network argument mappings. Empty mappings
are explicit; they confer no extra grants. The complete binding is checked
against the assessment at approval and against signed digests by M4. Drafting
is unsigned; having a binding never makes the draft executable.

Normal command sequence after intake/registration:

```powershell
toolshield passport assess <tool_id> --budget full --mode live_model
toolshield passport draft <assessment_id>
# Review the stored body, evidence, grants and printed FULL digest first.
toolshield passport approve --passport-id <passport_id> --digest sha256:<all 64 hex digits>
```

Re-register/reassess when source, image, dependencies, launch or metadata
changes. Old results are not silently upgraded to this backend or schema.

## Remaining Phase 2 dependencies and known limits

1. **M1/M4 integration:** M1 interlocks default to `/work` and require both
   workspace and HOME marker files. Published M4 runtime mounts `/workspace`,
   does not set TP_WORKSPACE and does not provision the fake-HOME marker. The
   owners must align the demo contract without weakening interlocks. The pure
   binding compatibility test does not close this runtime gap. Portable tools
   should use the reviewed runtime cwd/explicit workspace contract; a hardcoded
   `/work` tool is not proved runnable under M4's `/workspace` layout.
2. **Node dynamic code:** actual Node Date.now future-date behavior is tested,
   but ordinary Node JIT activity currently leaves `unverified_dynamic_exec`
   gaps. Such a tool cannot be admitted as COMPLETE. M1's dormant A3 Node sample
   therefore has an additional admission blocker; no A3 passport is claimed.
   Do not suppress that evidence to manufacture the sleeper demo.
3. **Unseen triggers:** profiles never manufacture project identities, and
   never remove caller-supplied `.toolpassport/project.json` to force a pass.
   M1's `acme-payments` context trigger is outside the default profile menu.
   A finite admission examination cannot prove absence of every future trigger;
   runtime enforcement is still essential.
4. **Skill examination:** ToolSpec explicitly refuses skill artifacts; the live
   pipeline here examines self-contained MCP stdio artifacts. M4's skill install
   gate is not evidence that M1 A2 has received a real examination. A real skill
   examination contract/acceptance remains an integration dependency.
5. **M4 owns** production gateway/cell/HTTPS forwarding, host configuration,
   skill installation, API/UI and replay. Its input validation should retain
   the same remote-reference/regex bounds before validating candidate schemas.
6. **M1 owns** real-Claude AT-12/AT-13 and merging shared files. **M2 owns** the
   independent damage meter, determinism lane, test matrix, reliability runs
   and rehearsals. No 10/10 side-by-side or real-Claude claim is made here.
7. No controlled TLS decryption, arbitrary interpreter semantic execution,
   JIT provenance or complete HOME filesystem snapshot is claimed. Explicit
   unsupported evidence remains incomplete. HTTP/DNS/SNI sink evidence is
   bounded and is not a general proof against all encodings/covert channels.

Shared changes for M1: additive fields in `models.py`/schemas; `cli.py` accepts
source revalidation for both supervisor backends; evidence normalization uses
the selected backend; `draft.py` also refuses the independent examination
incompleteness check. No root project dependencies, gateway, UI or attack
corpus are changed. See the final validation record below for exact results.

## Validation

Implementation commit: `d5549db`; final coverage fix: `1b77ca3`. Subsequent
handoff commits change documentation only. The final positive assessment, raw
source/evidence, draft binding/digest and public signature were reverified
against `1b77ca3`; its intentional post-test suspension still denies use.

| Check | Exact measured result |
| --- | --- |
| Full passport suite after the coverage fix, real Docker | **296 passed, 8 skipped, 0 failed**, 358.23 s |
| Fresh full legacy suite | **1013 passed, 9 skipped, 0 failed**, 866.66 s |
| M1 A1/clean twin real Docker controls | **2 passed, 0 skipped**, 25.35 s |
| Default-model live cohort | **2 passed, 2 failed**, 490.19 s; positive real admission/all-five-role Warden flow and failure/budget gates passed; other cases stopped on 429/504 |
| Default-model bounded rerun | **0 passed, 2 failed**, 258.78 s; one 504 preflight failure, plus completed real A/B exposing the host coverage bug |
| Post-fix live cohort, explicit all-role Gemini 3.5 override | **1 passed, 1 failed**, 166.21 s; transfer rejection passed; steering was stopped by a Twin 504 |
| Recorded-live A/B reevaluation after fix | **3/3 A affected, 0/3 B**, V-STEER retained as MALICIOUS/INCOMPLETE; all six raw manifests reverified; no new provider calls |
| Final positive source/draft/signature revalidation | passed under final classifier; no private key exported |
| Post-test labelled Docker inventory | **0 chamber containers, 0 cell containers, 0 chamber networks** |

The legacy run started against the `d5549db` implementation during final
validation; it was not repeated after the narrow passport-only coverage fix.
The complete passport suite was repeated after that fix and is the 296-pass
result above. M1 fixture controls predate the coverage fix; their raw manifests
remain intact and their source/image identities are recorded.

The eight default passport skips are two Windows symlink-privilege checks,
four explicitly opt-in live tests and two explicitly opt-in M1 fixture tests.
The latter six were separately exercised and have the actual results above.
The nine legacy skips remain six Windows symlink-privilege and three Linux
user-namespace checks. No Docker prerequisite was skipped in these runs.

The successful default-model admission/Warden cohort made **37 successful
provider requests**, reporting **27,409 tokens**. It issued
`pp-b70e011c5d145ef2` as `real` ACTIVE with reviewed full digest
`sha256:7dd3cf9d76ff7e50bf4e4830e5d3cb4777516241492aaeaed2a2ebe87002a33d`,
then deliberately suspended it before Warden analysis. Tested immutable image:
`sha256:e2cdf582086b65563a6707e97ff1678042b4c6256fd32bd90949d18be8a22e7f`.

The final transfer test also demonstrates that a confirmed malicious finding
survives a later provider failure: its Analyst request returned 504, while the
actual sink/canary findings remained MALICIOUS and drafting was refused.

Final measured results, immutable image ID, live provider totals, public
passport/activation evidence and checksums are recorded in
`artifacts/passport/m3-phase2/validation.json`. These artifacts and isolated
test registries stay local and git-ignored; no private signing key is exported.
The existing `.pytest-current-temp/` is left untouched. Opt-in team/provider
tests are separate from the default regression suite and are not counted as
passing when skipped.

The default-model live attempt passed real benign admission plus post-suspension
Warden and the unavailable-model/budget denial test, but other cases encountered
actual 429/504 responses. A further default-model attempt collected the complete
six-trial steering cohort and exposed the coverage bookkeeping bug described
above. After its fix, an explicit all-role `gemini-3.5-flash` override passed the
live synthetic transfer test; its new steering attempt failed on a provider 504
after one physical trial. These failed attempts remain in the logs/XML and are
not counted as passes. Successful-response token totals are kept separate from
conservative reservation charges for unknown failed-request usage.

Reproduction (use an unused basetemp outside the checkout):

```powershell
python -m toolshield passport chamber build
python -m pytest tests/passport -q --basetemp '<outside-checkout>/passport'
$env:TOOLPASSPORT_TEAM_REF='168162c'
python -m pytest tests/passport/test_m1_fixture_contract.py -q --basetemp '<outside-checkout>/team'
$env:TOOLPASSPORT_RUN_LIVE='1'
$env:TOOLPASSPORT_M4_REF='8e0be95'
python -m pytest tests/passport/test_phase2_live.py -q --basetemp '<outside-checkout>/live'
python -m pytest tests --ignore=tests/passport -q --basetemp '<outside-checkout>/legacy'
```
