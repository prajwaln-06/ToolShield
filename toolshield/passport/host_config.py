"""Reversible, project-local Claude Code MCP configuration. No global writes."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

from toolshield.passport.projection import _is_link


class HostConfigError(ValueError):
    pass


def safe_local_path(workspace: Path, relative: str) -> Path:
    root = Path(workspace).absolute()
    probe = Path(root.anchor)
    for part in root.parts[1:]:
        probe /= part
        if _is_link(probe):
            raise HostConfigError("workspace has a link/junction ancestor")
    target = root / relative
    if root not in target.absolute().parents:
        raise HostConfigError("target must be inside workspace")
    probe = root
    for part in Path(relative).parts:
        if part in {"..", "."}:
            raise HostConfigError("unsafe relative path")
        probe /= part
        if _is_link(probe):
            raise HostConfigError("config path has a link/junction")
    if target.exists() and target.stat().st_nlink != 1:
        raise HostConfigError("config must not be hard-linked")
    return target


def _atomic(path, data):
    temp = path.with_name(path.name + ".tp-" + uuid4().hex)
    try:
        with open(temp, "xb") as handle:
            handle.write(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def configure_host(workspace: Path, *, restore=False, python: str | None = None, demo_sandbox=False, warden=False,
                   only=None):
    root = Path(workspace).absolute()
    target = safe_local_path(root, ".mcp.json")
    receipt = safe_local_path(root, ".toolpassport-host-config.json")
    if restore:
        if not receipt.is_file():
            raise HostConfigError("no ToolPassport host-config receipt")
        record = json.loads(receipt.read_bytes())
        current = target.read_bytes() if target.exists() else b""
        if hashlib.sha256(current).hexdigest() != record["installed_sha256"]:
            raise HostConfigError("config changed after install; refusing to overwrite")
        if record["original_hex"] is None:
            target.unlink()
        else:
            _atomic(target, bytes.fromhex(record["original_hex"]))
        receipt.unlink()
        return {"host": "claude-code", "restored": True}
    if receipt.exists():
        raise HostConfigError("host config already installed; restore it before replacing")
    original = target.read_bytes() if target.exists() else None
    if original and len(original) > 1024 * 1024:
        raise HostConfigError("config exceeds limit")
    config = json.loads(original) if original else {}
    if not isinstance(config, dict) or not isinstance(config.get("mcpServers", {}), dict):
        raise HostConfigError("invalid MCP configuration")
    servers = config.setdefault("mcpServers", {})
    if "toolpassport" in servers:
        raise HostConfigError("toolpassport server already configured")
    executable = str(Path(python or sys.executable).resolve(strict=True))
    servers["toolpassport"] = {"command": executable,
        "args": ["-m", "toolshield", "passport", "gateway", "--workspace", str(root),
                 *(["--demo-sandbox"] if demo_sandbox else []), *(["--warden"] if warden else []),
                 *[arg for pid in (only or []) for arg in ("--only-passport", pid)]]}
    data = (json.dumps(config, sort_keys=True, indent=2) + "\n").encode()
    _atomic(receipt, json.dumps({"original_hex": None if original is None else original.hex(),
        "installed_sha256": hashlib.sha256(data).hexdigest()}).encode())
    _atomic(target, data)
    return {"host": "claude-code", "path": str(target), "installed": True,
            "restore": "toolshield passport host-config --host claude-code --workspace <dir> --restore"}
