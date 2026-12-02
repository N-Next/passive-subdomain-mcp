"""The package must not import or reference the Monitor monorepo."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SRC = PACKAGE_ROOT / "src"
PKG = SRC / "passive_subdomain_mcp"

FORBIDDEN_ROOTS = {
    "server", "workers", "exposure", "exposure_agent", "app",
    "pymongo", "motor", "redis", "celery", "mongoengine",
}
ALLOWED_THIRD_PARTY = {"httpx"}


def _python_files():
    return sorted(PKG.rglob("*.py"))


def _import_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])
    return roots


def test_no_monorepo_imports_in_any_module():
    for path in _python_files():
        roots = _import_roots(path)
        leaked = roots & FORBIDDEN_ROOTS
        assert not leaked, f"{path.relative_to(PKG)} imports {sorted(leaked)}"


def test_only_stdlib_and_httpx_are_imported():
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    for path in _python_files():
        for root in _import_roots(path):
            if root in ("passive_subdomain_mcp", "__future__"):
                continue
            if root in ALLOWED_THIRD_PARTY or root in stdlib:
                continue
            raise AssertionError(f"{path.relative_to(PKG)} imports unexpected module {root!r}")


def test_no_monorepo_paths_referenced_in_source():
    forbidden_fragments = (
        "server/", "workers/", "exposure-agent", "mongodb://", "redis://",
        "from server", "import server", "from workers", "import workers",
        "from exposure", "import exposure",
    )
    for path in _python_files():
        text = path.read_text(encoding="utf-8")
        for fragment in forbidden_fragments:
            assert fragment not in text, f"{path.relative_to(PKG)} references {fragment!r}"


def test_runs_from_a_clean_cwd_with_only_its_own_src_on_pythonpath():
    env = dict(os.environ, PYTHONPATH=str(SRC))
    env.pop("PASSIVE_SUBDOMAIN_MCP_TRUST_ENV", None)
    proc = subprocess.run(
        [sys.executable, "-m", "passive_subdomain_mcp", "--list-sources"],
        capture_output=True, text=True, env=env, timeout=60,
        cwd=tempfile.gettempdir(),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["count"] == 13


def test_imported_module_lives_under_this_package_only():
    env = dict(os.environ, PYTHONPATH=str(SRC))
    code = (
        "import json, sys, passive_subdomain_mcp.collect as c;"
        "print(json.dumps({'file': c.__file__,"
        "'leaked': sorted(m for m in sys.modules"
        " if m.split('.')[0] in {'server','workers','exposure','app'})}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True,
        env=env, timeout=60, cwd=tempfile.gettempdir(),
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["leaked"] == []
    assert Path(result["file"]).resolve().is_relative_to(PKG.resolve())
