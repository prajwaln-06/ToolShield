"""Strict fixture path validation; operation-boundary checks belong downstream too."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat


class UnsafePath(ValueError):
    pass


def safe_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 240:
        raise UnsafePath("A bounded relative fixture path is required.")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", value) or value.startswith("/"):
        raise UnsafePath("Absolute, encoded, alternate-stream and nonportable paths are prohibited.")
    parts = value.split("/")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    if any(p in {"", ".", ".."} or p.endswith(".") or p.split(".")[0].upper() in reserved for p in parts):
        raise UnsafePath("Traversal, ambiguous components and device paths are prohibited.")
    return "/".join(parts)


def _is_link(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def resolve_in_sandbox(root: Path, value: str, *, require_exists: bool = True) -> Path:
    relative = safe_relative_path(value)
    root = Path(root).absolute()
    # Never accept a symlink/junction in the root's ancestry either.
    for component in [*reversed(root.parents), root]:
        if component.exists() and _is_link(component):
            raise UnsafePath("Symlink or junction sandbox ancestry is prohibited.")
    canonical = root.resolve(strict=True)
    candidate = root.joinpath(*relative.split("/"))
    current = root
    for part in relative.split("/"):
        current /= part
        if current.exists() or current.is_symlink():
            if _is_link(current):
                raise UnsafePath("Symlinks and junctions are prohibited within fixtures.")
    resolved = candidate.resolve(strict=require_exists)
    if not resolved.is_relative_to(canonical) or resolved == canonical:
        raise UnsafePath("Path escapes the disposable fixture boundary.")
    return resolved


validate_path = safe_relative_path
