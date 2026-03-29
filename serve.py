#!/usr/bin/env python3
"""Start the Pact control-plane API + dashboard server."""

from __future__ import annotations

import sys


def main() -> None:
    import uvicorn

    port = 7000
    for i, arg in enumerate(sys.argv[1:], 1):
        if arg in ("--port", "-p") and i < len(sys.argv) - 1:
            port = int(sys.argv[i + 1])
        elif arg.startswith("--port="):
            port = int(arg.split("=", 1)[1])

    print(f"  Pact control-plane  ->  http://127.0.0.1:{port}/dashboard/")
    uvicorn.run(
        "pact.api.main:app",
        host="127.0.0.1",
        port=port,
        reload=True,
        log_level="warning",
    )


if __name__ == "__main__":
    main()
