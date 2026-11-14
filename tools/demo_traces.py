"""Fire every catalog demo attack through the real backend and print one trace line per layer.

    python -m tools.demo_traces [--out FILE]

Real components: the FastAPI app (in-process TestClient, real lifespan), a real mock MCP server
on a real port (rug-pulling, as in the demo), the real layers and the real Ollama judge. The
audit and schema databases are temporary, so the demo's own databases are not touched.

Exit code 1 if any catalog attack ends in ALLOW (a demo regression).
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=None)
    a = ap.parse_args()

    from fastapi.testclient import TestClient

    from mock_server.server import serve_in_thread

    lines: list[str] = []
    leaked: list[str] = []
    with tempfile.TemporaryDirectory() as tmp, serve_in_thread(rug_pull=True) as base:
        os.environ["TRISHUL_AUDIT_DB"] = str(Path(tmp) / "audit.db")
        os.environ["TRISHUL_SCHEMA_DB"] = str(Path(tmp) / "snapshots.db")
        os.environ["TRISHUL_MCP_URL"] = f"{base}/mcp"
        from backend.main import app
        with TestClient(app) as client:
            for att in client.get("/api/attacks").json():
                r = client.post("/api/simulate", json={"attack_id": att["id"]})
                r.raise_for_status()
                body = r.json()
                lines.append(f"== {att['id']}: final {body['final_verdict']}"
                             f" blocked_at_layer={body['blocked_at_layer']}"
                             f" forwarded={body['forwarded']} total={body['total_latency_ms']:.0f} ms")
                for t in body["trace"]:
                    lines.append(f"   L{t['layer']:<4} {t['name']:<13} {t['verdict']:<8} "
                                 f"{t['latency_ms']:>9.2f} ms  {(t['reasoning'] or '')[:150]}")
                if body["final_verdict"] != "BLOCK":
                    leaked.append(att["id"])
    lines.append(f"RESULT: {'REGRESSION, reached the agent: ' + ', '.join(leaked) if leaked else 'all catalog attacks BLOCKED'}")
    text = "\n".join(lines)
    print(text)
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(text + "\n", encoding="utf-8")
    return 1 if leaked else 0


if __name__ == "__main__":
    sys.exit(main())
