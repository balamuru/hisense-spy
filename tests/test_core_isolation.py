"""Tests for NFR-01: Core library must stay strictly zero-dependency (no web/prom imports)."""

from __future__ import annotations

import ast
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "hisense_spy"
FORBIDDEN_CORE_IMPORTS = {"fastapi", "uvicorn", "starlette", "prometheus_client", "requests"}


def test_core_imports_without_optional_extras_installed() -> None:
    """Walk AST of all non-adapter modules under src/hisense_spy to enforce dependency isolation."""
    violations: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        rel = py_file.relative_to(SRC_ROOT)
        # Optional adapters and CLI optional hooks are explicitly outside zero-dep core
        if rel.parts[0] == "adapters" or rel.name == "cli.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_CORE_IMPORTS:
                        violations.append(f"{rel}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_CORE_IMPORTS:
                    violations.append(f"{rel}: from {node.module} import ...")

    assert violations == [], f"Core library imported optional dependencies: {violations}"
