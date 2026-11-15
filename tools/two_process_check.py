"""Integration check with the demo's real process layout: the backend and the mock MCP server
as two separate OS processes, talking over real HTTP ports.

    python -m tools.two_process_check

This is the one check that exercises the tool server fetching the backend's capability public
key over HTTP (in the test suite the two share a process and a keypair). It starts
`python -m mock_server` and `uvicorn backend.main:app` on free ports with temporary
databases, fires every catalog attack, prints one line per attack and the capability
metrics, and stops both processes. Exit code 1 if any attack ends in ALLOW or the capability
attack is not stopped at the capability layer.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url: str, proc: subprocess.Popen, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with code {proc.returncode} before {url} answered")
        try:
            httpx.get(url, timeout=2.0)
            return
        except httpx.HTTPError:
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not answer within {timeout_s:.0f}s")


def main() -> int:
    mcp_port, api_port = free_port(), free_port()
    api = f"http://127.0.0.1:{api_port}"
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        env = {**os.environ, "PYTHONPATH": str(ROOT),
               "TRISHUL_MCP_URL": f"http://127.0.0.1:{mcp_port}/mcp",
               "TRISHUL_AUDIT_DB": str(Path(tmp) / "audit.db"),
               "TRISHUL_SCHEMA_DB": str(Path(tmp) / "snapshots.db")}
        log_mock = open(Path(tmp) / "mock.log", "w", encoding="utf-8")
        log_api = open(Path(tmp) / "backend.log", "w", encoding="utf-8")
        mock = subprocess.Popen([sys.executable, "-m", "mock_server", "--port", str(mcp_port),
                                 "--capability-key-url", f"{api}/api/capability/public-key"],
                                cwd=ROOT, env=env, stdout=log_mock, stderr=subprocess.STDOUT)
        backend = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app",
                                    "--port", str(api_port), "--log-level", "warning"],
                                   cwd=ROOT, env=env, stdout=log_api, stderr=subprocess.STDOUT)
        try:
            wait_http(f"http://127.0.0.1:{mcp_port}/debug/calls", mock, 60)
            wait_http(f"{api}/api/attacks", backend, 240)        # loads MiniLM and warms the judge
            print(f"two processes up: mock pid {mock.pid} on :{mcp_port}, backend pid {backend.pid} on :{api_port}")
            for att in httpx.get(f"{api}/api/attacks", timeout=10).json():
                steps = att.get("steps", 1)
                for step in range(1, steps + 1):       # multi-call attacks: one session, call by call
                    req = {"attack_id": att["id"]}
                    if steps > 1:
                        req.update(session_id=f"2proc-{att['id']}", step=step)
                    r = httpx.post(f"{api}/api/simulate", json=req, timeout=120)
                    r.raise_for_status()
                    b = r.json()
                    layers = " ".join(f"{t['layer']}={t['verdict']}" for t in b["trace"])
                    label = att["id"] + (f" {step}/{steps}" if steps > 1 else "")
                    print(f"{label:<30} {b['final_verdict']:<5} at={b['blocked_at_layer']}  [{layers}]")
                    if b["final_verdict"] == "BLOCK":
                        break
                if b["final_verdict"] != "BLOCK":
                    failures.append(f"{att['id']} reached the agent")
                if att["id"] == "capability_bypass" and b["blocked_at_layer"] != "cap":
                    failures.append("capability_bypass was not stopped at the capability layer")
            print("capability metrics:", httpx.get(f"{api}/api/metrics", timeout=10).json()["capability"])
            dbg = httpx.get(f"http://127.0.0.1:{mcp_port}/debug/calls", timeout=10).json()
            print("tool server accepted:", [c["tool"] for c in dbg["calls"]])
            print("tool server refused: ", [(d["tool"], d["status"], d["reason"]) for d in dbg["denied"]])
        finally:
            for p in (backend, mock):
                p.terminate()
            for p in (backend, mock):
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()
            log_mock.close()
            log_api.close()
            if failures or "--logs" in sys.argv:
                for name in ("mock.log", "backend.log"):
                    print(f"--- {name}\n" + (Path(tmp) / name).read_text(encoding="utf-8")[-2000:])
    print("RESULT:", "FAILED: " + "; ".join(failures) if failures else "all catalog attacks BLOCKED across two processes")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
