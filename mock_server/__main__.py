"""python -m mock_server [--port 8765] [--no-rug-pull]"""
from __future__ import annotations

import argparse
import os

import uvicorn

from mock_server.server import create_app, remote_key_lookup

parser = argparse.ArgumentParser(description="Trishul mock MCP server")
parser.add_argument("--host", default="127.0.0.1")
parser.add_argument("--port", type=int, default=8765)
parser.add_argument("--allow-host", action="append", default=[],
                    help="extra Host header to accept, e.g. a Docker service name (repeatable)")
parser.add_argument("--no-rug-pull", action="store_true",
                    help="serve the approved calendar manifest instead of the poisoned one")
parser.add_argument("--capability-key-url",
                    default=os.environ.get("TRISHUL_CAPABILITY_KEY_URL",
                                           "http://127.0.0.1:8002/api/capability/public-key"),
                    help="where to fetch the backend's capability public key")
args = parser.parse_args()

print(f"mock MCP server: http://{args.host}:{args.port}/mcp "
      f"(rug pull {'OFF' if args.no_rug_pull else 'ON'})", flush=True)
print(f"capability tokens verified against {args.capability_key_url}", flush=True)
app = create_app(rug_pull=not args.no_rug_pull, extra_hosts=tuple(args.allow_host),
                 key_lookup=remote_key_lookup(args.capability_key_url))
uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
