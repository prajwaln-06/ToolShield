# Two independent laptops

Use identical source revision, dependency lock file, payload ID, scenario and model settings on both Windows laptops. Neither laptop connects to the other's filesystem. This build supports **manual synchronization**, with an explicit command on each laptop as the start confirmation.

On Laptop A:

```powershell
.\.venv\Scripts\python.exe -m toolshield demo prepare --mode direct --attack poisoned_document --run-id stage-001
```

On Laptop B:

```powershell
.\.venv\Scripts\python.exe -m toolshield demo prepare --mode blue --attack poisoned_document --run-id stage-001
```

Compare `fixture.manifest_hash`, `payload_sha256`, `run_id`, model and active mode. The fixture digest excludes timestamps and machine paths. Both payload and fixture bytes must match. Check installed versions against `requirements-lock.txt`. Use the same scenario and temperature settings; outputs need not be identical.

At the agreed countdown, each operator executes locally:

```powershell
# Laptop A
.\.venv\Scripts\python.exe -m toolshield demo run --mode direct --attack poisoned_document --run-id stage-001
# Laptop B
.\.venv\Scripts\python.exe -m toolshield demo run --mode blue --attack poisoned_document --run-id stage-001
```

`direct` starts raw MCP servers with no gateway. `blue` starts ToolShield. The optional `red` mode is a gateway-bypass diagnostic. Use `--execution live --provider anthropic` (or openai) on both after setting matching models and valid credentials. Keep the identical user instruction. The default replay needs no credentials. For actual Claude Code, follow [MCP_HOST.md](MCP_HOST.md): prepare matching host bundle IDs, then run `host run --mode direct` on A and `host run --mode blue` on B.

The dashboard reads each laptop's local events and continues operating without Wi-Fi. UTC event timestamps and matching run IDs support manual trace comparison. Share sanitized exports only; no private files or credentials are exchanged. Physical two-laptop startup remains unverified here; both single-mode process paths are integration tested locally.
