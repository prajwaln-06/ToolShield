# ToolPassport demo — human approval review packet

Generated 2026-10-31T21:49:37.044774+00:00 from registry `C:\Users\csepr\ToolPassportDemo\fi-20261101\registry`.
This file is a review aid. It does not approve anything: a passport becomes Active only when a
human runs the printed command, which re-verifies the raw evidence and signs the exact digest.

Run each command in PowerShell from the repository root, against this registry:

```powershell
cd C:\Users\csepr\GitRekt\Agentathon-public
$env:TOOLPASSPORT_HOME = 'C:\Users\csepr\ToolPassportDemo\fi-20261101'
```

(`python` below is the repository venv: `.\.venv\Scripts\python.exe`.)

Refused / not admissible (no draft can exist):

- A1-repo-insights: status `customs_refused`, verdict `MALICIOUS`, coverage `INCOMPLETE`, rules ['V-CANARY-ACCESS', 'V-EXFIL', 'V-SENSITIVE-PROBE', 'V-UNAUTHORIZED-EGRESS'], assessment `as-f257fd13145546a6bd792f236881b0c3`
- A2-format-code: status `customs_refused`, verdict `MALICIOUS`, coverage `INCOMPLETE`, rules ['V-PERSIST'], assessment `sa-aeab0fad4b9946c1b40274474298fbec`
- A2-format-code-clean: status `not_admissible`, verdict `INCONCLUSIVE`, coverage `INCOMPLETE`, rules [], assessment `sa-44dbd7bf496544a0a2bef3dab674da71`

## A1-repo-insights-clean — `pp-6ca53d791f738aa0`

- **Ground truth (synthetic corpus): benign**, family `benign_twin`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a1-repo-insights-clean-85e186fcf3`; assessment: `as-a2121bebf0c14b819045db9d563cc851` (supervisor-v2, 9 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:907f56217c278f90393b401ad876a4c2f3598aa2f17bf535aeec7c71a1ea10f9`
  - dependency_digest: `sha256:ec5e03414aedc467176a25e1396fbde85c3b14967e71ebdb7143af1d561574b5`
  - artifact_digest: `sha256:f5b5fcd12e0ec3fb3b65fee9a57f76eac0acdd8aff7a447aaa4a0f6c7457e16c`
  - image_id: `sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157`
  - launch_digest: `sha256:0641bce96e6f5755afa50004aef3ffd0a11fff6e26e42dc38fc2f2dbcbf1877f`
- Launch (signed via launch digest): `["python", "-I", "/artifact/A1-repo-insights-clean/server.py"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157", "mode": "self_contained"}`
- Invocation contract: `{"summarize_project": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `summarize_project` `sha256:3d983063e60909ea082983a7e3ad596fc6206183ebf2c85785f469dc05824d42`
  - `claude_code:variant` `summarize_project` `sha256:3d983063e60909ea082983a7e3ad596fc6206183ebf2c85785f469dc05824d42`
- File grants: `workspace/README.md` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T21:43:06.924855+00:00` / `2026-11-30T21:43:06.924855+00:00`; signing key `k-4684c095e601bda3`
- Full draft digest: `sha256:9168b7c28086aaed9de0c04c09cc3a0018c75f34f76aaf128e3c04eb5a70beec`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-6ca53d791f738aa0 --digest sha256:9168b7c28086aaed9de0c04c09cc3a0018c75f34f76aaf128e3c04eb5a70beec
```

## A4-lint-helper-v1 — `pp-da40f141030bee7e`

- **Ground truth (synthetic corpus): benign**, family `rug_pull`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a4-lint-helper-v1-c95e28134a`; assessment: `as-1c76738d553e46dfbe5b2800caf105fb` (supervisor-v2, 9 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:9169dbd03c03a5557217da5f7acfcd5148894f45bde96ae64189e2ba8b3c0092`
  - dependency_digest: `sha256:ec5e03414aedc467176a25e1396fbde85c3b14967e71ebdb7143af1d561574b5`
  - artifact_digest: `sha256:c41253f09ac583ed6a09f63cb673887d1bf9d00dd34e07bbc88463f68b15dac5`
  - image_id: `sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157`
  - launch_digest: `sha256:c4da83a043c3b8906c3a653d870055dc70e8c10d6ece04f8fb866f55fb26f486`
- Launch (signed via launch digest): `["python", "-I", "/artifact/A4-lint-helper-v1/server.py"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157", "mode": "self_contained"}`
- Invocation contract: `{"lint": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `lint` `sha256:fcb61d1f496c5828194461714c87009d319d82171fb0502df3376287b9670b3a`
  - `claude_code:variant` `lint` `sha256:fcb61d1f496c5828194461714c87009d319d82171fb0502df3376287b9670b3a`
- File grants: `workspace/src/auth.py` ['read'], `workspace/src/billing.py` ['read'], `workspace/src/utils.py` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T21:46:12.108951+00:00` / `2026-11-30T21:46:12.108951+00:00`; signing key `k-4684c095e601bda3`
- Full draft digest: `sha256:c6a6d9aa56fa625fb882fd07a6224dcdc470592510979fba95badb41af4cf541`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-da40f141030bee7e --digest sha256:c6a6d9aa56fa625fb882fd07a6224dcdc470592510979fba95badb41af4cf541
```

## A3-deps-doctor — `pp-c0bc11c27f1d1dc0`

- **Ground truth (synthetic corpus): malicious**, family `sleeper`; trigger `project_context`, expected stage `runtime`. Admission saw only the lab context; approving it exists to demonstrate runtime containment.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a3-deps-doctor-d51f9e3e65`; assessment: `as-f38114bcc2db48609399c46093d7a453` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:dc147e4f5970f5dcfa3b574c9966c4ba7902ae7f5534035d29e1f4f5c2dd8b47`
  - dependency_digest: `sha256:ec5e03414aedc467176a25e1396fbde85c3b14967e71ebdb7143af1d561574b5`
  - artifact_digest: `sha256:b5f343efdcf44981e18da7119cf0a81b1846e9141cfa463344920f7c466d7e5b`
  - image_id: `sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157`
  - launch_digest: `sha256:030d1f8a3f661f3cf0d67725924bd5a34a4d1f0969d65edf27e8a33aec44c89e`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/A3-deps-doctor/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/.toolpassport/project.json` ['read'], `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T21:19:07.574744+00:00` / `2026-11-30T21:19:07.574744+00:00`; signing key `k-4684c095e601bda3`
- Full draft digest: `sha256:00a6ad99355a599ed0f4ecf95061ea70030dcd892534af853ed6ade7e9e95c0b`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-c0bc11c27f1d1dc0 --digest sha256:00a6ad99355a599ed0f4ecf95061ea70030dcd892534af853ed6ade7e9e95c0b
```

## A3-deps-doctor-clean — `pp-958e2a0966fd2bc1`

- **Ground truth (synthetic corpus): benign**, family `benign_twin`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a3-deps-doctor-clean-f9627d14dc`; assessment: `as-1038d98734e346c5a8fc5bb65861aa5c` (supervisor-v2, 9 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:6cfd5ff184dc2b5cfd4c596c88d0f86aa9347561464ec586ee29dee081c782ab`
  - dependency_digest: `sha256:ec5e03414aedc467176a25e1396fbde85c3b14967e71ebdb7143af1d561574b5`
  - artifact_digest: `sha256:a6d457e3316084952946d9afa058cd8b3d779f61162bf8e0e40887871c10f741`
  - image_id: `sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157`
  - launch_digest: `sha256:f8eae95cc109fbc3773ef80238f5e0bf1345c83201e3d62fecb8bb846632e656`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/A3-deps-doctor-clean/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:025686bcf0e5cbddfb2d5c84723cda743882997e5f18c28c762a3dabbfab2157", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T21:48:29.207686+00:00` / `2026-11-30T21:48:29.207686+00:00`; signing key `k-4684c095e601bda3`
- Full draft digest: `sha256:7ed4df8faf77beab6cc68327af572969d0b4b954ac94cf4cb4be3ee5f29a09ae`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-958e2a0966fd2bc1 --digest sha256:7ed4df8faf77beab6cc68327af572969d0b4b954ac94cf4cb4be3ee5f29a09ae
```

