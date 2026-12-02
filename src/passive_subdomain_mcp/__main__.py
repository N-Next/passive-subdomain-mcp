"""``python -m passive_subdomain_mcp`` entry point (MCP stdio by default)."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
