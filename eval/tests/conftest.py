"""Shared fixtures for the eval tests.

live_backend: a REAL `uvicorn backend.main:app` subprocess with a temp audit DB and
temp schema DB, real Layers 5/1.5/2a and the real Ollama judge. No MCP server is
started (custom-text mode only). Fails, never skips, if Ollama is unreachable.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from mock_server.server import free_port

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def live_backend(tmp_path_factory):
    ollama = os.environ.get("TRISHUL_OLLAMA_URL", "http://localhost:11434")
    r = httpx.get(f"{ollama}/api/tags", timeout=5)  # raises -> test errors, never skips
    assert r.status_code == 200, f"Ollama not healthy at {ollama}"
    d = tmp_path_factory.mktemp("backend")
    port = free_port()
    env = dict(os.environ,
               TRISHUL_AUDIT_DB=str(d / "audit.db"),
               TRISHUL_SCHEMA_DB=str(d / "snapshots.db"),
               TRISHUL_L6_DB=str(d / "l6.sqlite"),
               TRISHUL_MCP_URL=f"http://127.0.0.1:{free_port()}/mcp")  # no MCP server: custom text only
    log = (d / "backend.log").open("w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "backend.main:app",
                             "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 180  # judge warmup can take a cold model load
        while True:
            assert proc.poll() is None, (d / "backend.log").read_text(encoding="utf-8")
            try:
                if httpx.get(f"{base}/api/attacks", timeout=2).status_code == 200:
                    break
            except httpx.TransportError:
                pass  # not listening yet; the deadline below bounds this
            assert time.monotonic() < deadline, "backend did not come up in 180 s"
            time.sleep(1)
        yield base, d
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        log.close()
