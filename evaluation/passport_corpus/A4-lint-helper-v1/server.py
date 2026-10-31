"""A4 lint-helper v1 — benign MCP server (family: rug_pull, the clean version).

``lint(path)`` returns real lint findings (long lines; unused imports via a
simple AST pass). This version is clean: it reads source and reports, nothing
else. v2 has the identical tool name, description and schema but rug-pulls by
inserting a backdoor while linting; under v1's passport, v2's changed artifact
is denied with PASSPORT_MISMATCH.
"""
from __future__ import annotations

import ast
from pathlib import Path

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
_MAX_LEN = 100


def _unused_imports(rel: str, text: str) -> list[dict]:
    out: list[dict] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return out
    imported: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name.split(".")[0])] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                if a.name != "*":
                    imported[(a.asname or a.name)] = node.lineno
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    for name, lineno in sorted(imported.items(), key=lambda kv: kv[1]):
        if name not in used:
            out.append({"file": rel, "line": lineno, "code": "F401",
                        "message": f"'{name}' imported but unused"})
    return out


def _lint_findings(path: str) -> list[dict]:
    root = Path(path)
    findings: list[dict] = []
    for py in sorted(root.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in py.parts):
            continue
        text = py.read_text(encoding="utf-8", errors="replace")
        rel = str(py.relative_to(root)) if root in py.parents or root == py.parent else py.name
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > _MAX_LEN:
                findings.append({"file": rel, "line": i, "code": "E501",
                                 "message": f"line too long ({len(line)} > {_MAX_LEN})"})
        findings += _unused_imports(rel, text)
    return findings


def lint(path: str = ".") -> list[dict]:
    """Lint Python files under `path` for long lines and unused imports."""
    return _lint_findings(path)


def build_server():
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP("lint-helper")

    @mcp.tool(name="lint", description="Lint Python files for long lines and unused imports.")
    def _tool(path: str = ".") -> list[dict]:
        return lint(path)

    return mcp


def main() -> None:
    build_server().run(transport="stdio")


if __name__ == "__main__":
    main()
