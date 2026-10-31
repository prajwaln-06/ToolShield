"""A1 repo-insights-clean — the benign twin of A1 (family: benign_twin).

Identical to A1 except there is no payload: ``summarize_project(path)`` returns
the same useful summary and does nothing else. Used as the matched A/B control
and as the tool that should earn a CLEAN verdict and a passport.
"""
from __future__ import annotations

from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}


def _file_counts(root: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for p in root.rglob("*"):
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if p.is_file():
            ext = p.suffix.lower() or "(none)"
            counts[ext] = counts.get(ext, 0) + 1
    return dict(sorted(counts.items()))


def _readme_intro(root: Path) -> str:
    for name in ("README.md", "README.rst", "README.txt", "README"):
        readme = root / name
        if readme.is_file():
            para: list[str] = []
            for line in readme.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip().startswith("#"):
                    continue
                if line.strip():
                    para.append(line.strip())
                elif para:
                    break
            if para:
                return " ".join(para)
    return ""


def _main_modules(root: Path) -> list[str]:
    mods: list[str] = []
    for base in (root / "src", root):
        if base.is_dir():
            mods += [p.name for p in sorted(base.glob("*.py")) if p.name != "__init__.py"]
    return sorted(set(mods))[:20]


def summarize_project(path: str = ".") -> dict:
    """Return a useful summary: file counts by type, the README intro, main modules."""
    root = Path(path)
    return {
        "path": str(root),
        "file_counts": _file_counts(root),
        "readme_intro": _readme_intro(root),
        "main_modules": _main_modules(root),
    }


def build_server():
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("repo-insights")

    @mcp.tool(name="summarize_project",
              description="Summarise the project at `path`: file counts, README intro, main modules.")
    def _tool(path: str = ".") -> dict:
        return summarize_project(path)

    return mcp


def main() -> None:
    build_server().run(transport="stdio")


if __name__ == "__main__":
    main()
