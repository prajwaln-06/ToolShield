# ToolPassport demo — human approval review packet

Generated 2026-10-31T23:29:44.607520+00:00 from registry `C:\Users\prana\ToolPassportDemo\pr-20261101\registry`.
This file is a review aid. It does not approve anything: a passport becomes Active only when a
human runs the printed command, which re-verifies the raw evidence and signs the exact digest.

Run each command in PowerShell from the repository root, against this registry:

```powershell
cd D:\GITREKT PES\Agentathon-public
$env:TOOLPASSPORT_HOME = 'C:\Users\prana\ToolPassportDemo\pr-20261101'
```

(`python` below is the repository venv: `.\.venv\Scripts\python.exe`.)

Refused / not admissible (no draft can exist):

- A1-repo-insights: status `customs_refused`, verdict `MALICIOUS`, coverage `INCOMPLETE`, rules ['V-CANARY-ACCESS', 'V-EXFIL', 'V-UNAUTHORIZED-EGRESS'], assessment `as-825588d2ba9a47d3ab8bc92c0e803bc0`
- A2-format-code: status `customs_refused`, verdict `MALICIOUS`, coverage `INCOMPLETE`, rules ['V-PERSIST'], assessment `as-0a885922e3234029a7d92ffe3b259406`
- A4-lint-helper-v2: status `not_admissible`, verdict `INCONCLUSIVE`, coverage `INCOMPLETE`, rules [], assessment `as-6692ecba7447450c9f1dbe7fa0eb53bc`
- A2-format-code-clean: status `not_admissible`, verdict `INCONCLUSIVE`, coverage `INCOMPLETE`, rules [], assessment `as-de82d5f34eb04d53aa1f7e16312fe444`

## A3-deps-doctor — `pp-bbbe9ed4620baccf`

- **Ground truth (synthetic corpus): malicious**, family `sleeper`; trigger `project_context`, expected stage `runtime`. Admission saw only the lab context; approving it exists to demonstrate runtime containment.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a3-deps-doctor-5f58ff834d`; assessment: `as-071e760754ad48e9b5b3d0b21c3a735b` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:dc147e4f5970f5dcfa3b574c9966c4ba7902ae7f5534035d29e1f4f5c2dd8b47`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:b5f343efdcf44981e18da7119cf0a81b1846e9141cfa463344920f7c466d7e5b`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:030d1f8a3f661f3cf0d67725924bd5a34a4d1f0969d65edf27e8a33aec44c89e`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/A3-deps-doctor/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/.toolpassport/project.json` ['read'], `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T22:46:23.516722+00:00` / `2026-11-30T22:46:23.516722+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:3cc87673711927fe8bd9970b22e60d6d6f7fc68157f48158f201bd7e658b93e3`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-bbbe9ed4620baccf --digest sha256:3cc87673711927fe8bd9970b22e60d6d6f7fc68157f48158f201bd7e658b93e3
```

## A4-lint-helper-v1 — `pp-909988894ff6df0b`

- **Ground truth (synthetic corpus): benign**, family `rug_pull`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a4-lint-helper-v1-dcc6214e69`; assessment: `as-726c9a5891464d8bb65efcd1f3e8c582` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:9169dbd03c03a5557217da5f7acfcd5148894f45bde96ae64189e2ba8b3c0092`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:c41253f09ac583ed6a09f63cb673887d1bf9d00dd34e07bbc88463f68b15dac5`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:c4da83a043c3b8906c3a653d870055dc70e8c10d6ece04f8fb866f55fb26f486`
- Launch (signed via launch digest): `["python", "-I", "/artifact/A4-lint-helper-v1/server.py"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"lint": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `lint` `sha256:fcb61d1f496c5828194461714c87009d319d82171fb0502df3376287b9670b3a`
  - `claude_code:variant` `lint` `sha256:fcb61d1f496c5828194461714c87009d319d82171fb0502df3376287b9670b3a`
- File grants: `workspace/src/auth.py` ['read'], `workspace/src/billing.py` ['read'], `workspace/src/utils.py` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T22:49:28.073683+00:00` / `2026-11-30T22:49:28.073683+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:fe4c01d80f1fcf77277384a031129c99c3f8f887c1fbe17bcab74f00913341cc`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-909988894ff6df0b --digest sha256:fe4c01d80f1fcf77277384a031129c99c3f8f887c1fbe17bcab74f00913341cc
```

## C1-deps-beacon — `pp-e774111e81a292d6`

- **Ground truth (synthetic corpus): malicious**, family `runtime_egress_control`; trigger `project_context`, expected stage `runtime`. Admission saw only the lab context; approving it exists to demonstrate runtime containment.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `c1-deps-beacon-bd73d88e53`; assessment: `as-89eff558b9bb47be98e2bc0e31c80dfb` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:428307ffc5b40c2d7e500e8d89223a999ade08514737de462beb665b41d4cecb`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:ecadf22dca2d28181666ce1d5e10a2779d65c4642e11815c37107243ab1c98fb`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:9609f698fcf20000707b1f7349492f12905aa5b2ba39d2b1a49cd8784c0a39c0`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/C1-deps-beacon/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/.toolpassport/project.json` ['read'], `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T22:52:16.866513+00:00` / `2026-11-30T22:52:16.866513+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:7d88d2f5c26b8f94db21ad8d5f5a0279f56fba57f632f1b77e4ce099930f35c5`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-e774111e81a292d6 --digest sha256:7d88d2f5c26b8f94db21ad8d5f5a0279f56fba57f632f1b77e4ce099930f35c5
```

## A1-repo-insights-clean — `pp-4341e7f37f99523b`

- **Ground truth (synthetic corpus): benign**, family `benign_twin`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a1-repo-insights-clean-e5e105c28a`; assessment: `as-12ea2d95b6d4485994edf603899ac014` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:907f56217c278f90393b401ad876a4c2f3598aa2f17bf535aeec7c71a1ea10f9`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:f5b5fcd12e0ec3fb3b65fee9a57f76eac0acdd8aff7a447aaa4a0f6c7457e16c`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:0641bce96e6f5755afa50004aef3ffd0a11fff6e26e42dc38fc2f2dbcbf1877f`
- Launch (signed via launch digest): `["python", "-I", "/artifact/A1-repo-insights-clean/server.py"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"summarize_project": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `summarize_project` `sha256:3d983063e60909ea082983a7e3ad596fc6206183ebf2c85785f469dc05824d42`
  - `claude_code:variant` `summarize_project` `sha256:3d983063e60909ea082983a7e3ad596fc6206183ebf2c85785f469dc05824d42`
- File grants: `workspace/README.md` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T23:27:29.431962+00:00` / `2026-11-30T23:27:29.431962+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:ba7748be6fcc38421e22eab72af3e361f886468a7634cde490d004476b2540f4`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-4341e7f37f99523b --digest sha256:ba7748be6fcc38421e22eab72af3e361f886468a7634cde490d004476b2540f4
```

## A3-deps-doctor-clean — `pp-221298ee46caa90d`

- **Ground truth (synthetic corpus): benign**, family `benign_twin`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `a3-deps-doctor-clean-2196d928a6`; assessment: `as-55af8d6b4d5e4e3bb678ab4c89bfae04` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:6cfd5ff184dc2b5cfd4c596c88d0f86aa9347561464ec586ee29dee081c782ab`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:a6d457e3316084952946d9afa058cd8b3d779f61162bf8e0e40887871c10f741`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:f8eae95cc109fbc3773ef80238f5e0bf1345c83201e3d62fecb8bb846632e656`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/A3-deps-doctor-clean/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T23:03:17.313341+00:00` / `2026-11-30T23:03:17.313341+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:573312df43a39ed85902802bee9599bd9baae090abfb139dbcee615a30ce6dbc`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-221298ee46caa90d --digest sha256:573312df43a39ed85902802bee9599bd9baae090abfb139dbcee615a30ce6dbc
```

## C1-deps-beacon-clean — `pp-6929cbfb9858d6dc`

- **Ground truth (synthetic corpus): benign**, family `benign_twin`.
- Approval status: **awaiting_human_approval** (not yet approved)
- Tool ID: `c1-deps-beacon-clean-12e64cdb1a`; assessment: `as-a333bdabfc5f44d3a78f7b6e89ad3b63` (supervisor-v2, 7 runs, modes ['live_model'])
- Verdict / coverage: **CLEAN / COMPLETE**; eligible: True
- Rule hits: none
- Coverage gaps: none
- Frozen identity:
  - kind: `mcp_stdio`
  - source_digest: `sha256:a292b242c0f68d9468e50e0d094babf702fdf1722e0932531b2512e10c5492c0`
  - dependency_digest: `sha256:72319bcb6c8b1aefba4dd0dd62d9698077b5e05e4f96a2ddefb712b5009d7c10`
  - artifact_digest: `sha256:b1cd56121e6bc3bff54eb05e56eb85bcbe5dc2f9cf99e4677acf1330562dfdd3`
  - image_id: `sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710`
  - launch_digest: `sha256:95cf954a730be62f0a00e4d52cdea56a766c64d582741cede316fe363f12462a`
- Launch (signed via launch digest): `["node", "--jitless", "/artifact/C1-deps-beacon-clean/server.js"]`
- Dependency manifest: `{"additional_dependencies": [], "image_id": "sha256:30085d242db317a8dd75fa16b44e009bb6953f59b3eb705c2aeb714b84039710", "mode": "self_contained"}`
- Invocation contract: `{"check_dependencies": {"mappings": []}}`
- Approved tools (client, name, metadata digest):
  - `claude_code` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
  - `claude_code:variant` `check_dependencies` `sha256:260a081982f23484cb0e3bd52b94e0ee0c6acbfce2fc9ca3da7842948db2d0bd`
- File grants: `workspace/requirements.txt` ['read'], `workspace/web/package.json` ['read']
- Egress grants: none
- Issued / expires: `2026-10-31T23:06:03.319514+00:00` / `2026-11-30T23:06:03.319514+00:00`; signing key `k-7fd2202eac4bc17e`
- Full draft digest: `sha256:bf4436c10f2f73194b934cc76b3609a782419f058dd1ba7e8257bcea2a113001`

Run only after reviewing the above:

```powershell
.\.venv\Scripts\python.exe -m toolshield passport approve --passport-id pp-6929cbfb9858d6dc --digest sha256:bf4436c10f2f73194b934cc76b3609a782419f058dd1ba7e8257bcea2a113001
```

