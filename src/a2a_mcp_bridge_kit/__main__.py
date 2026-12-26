"""Allow running `python3 -m a2a_mcp_bridge_kit`."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
