"""End-to-end check of Layer 0 (core/, Rust) with a real MCP client as the agent.

Run inside the compose network (needs the core, the backend worker API and the mock server):

    docker compose run --rm --no-deps --entrypoint python certs -m tools.core_e2e

Nothing is mocked: the official MCP SDK client and raw JSON-RPC over HTTP talk to the Rust core,
which forwards to the real mock MCP server (rug pull ON) and asks the real worker API over mTLS
(real layers, real Ollama judges). Capability tokens come from the worker's mTLS-only
issue-token endpoint, presented with the core's client certificate (orchestrator role).
Prints one line per scenario and exits 1 if any scenario's expectation fails.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import ssl
import sys
import time

import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

CORE = "http://core:8766/mcp"
DIRECT = "http://mock-server:8765/mcp"
WORKER = "https://backend:8443"
BACKEND = "http://backend:8002"
HTTPS = "https://tls:8443"
CERT = ("/certs/core.pem", "/certs/core.key")
CA = "/certs/ca.pem"
ACCEPT = "application/json, text/event-stream"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str) -> None:
    results.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}", flush=True)


def _mtls() -> ssl.SSLContext:
    """Trust only the Layer 0 CA and present the core's client certificate (httpx 0.28 takes an
    SSLContext; the per-request cert= argument is gone)."""
    ctx = ssl.create_default_context(cafile=CA)
    ctx.load_cert_chain(*CERT)
    return ctx


def token(tool: str) -> str:
    r = httpx.post(f"{WORKER}/v1/issue-token", json={"tool_name": tool}, verify=_mtls(), timeout=10)
    r.raise_for_status()
    return r.json()["token"]


def parse(resp: httpx.Response, rid: int) -> dict:
    ct = resp.headers.get("content-type", "")
    if ct.startswith("text/event-stream"):
        for block in resp.text.replace("\r\n", "\n").split("\n\n"):
            data = "\n".join(l[5:].lstrip() for l in block.splitlines() if l.startswith("data:"))
            if data.strip():
                m = json.loads(data)
                if m.get("id") == rid:
                    return m
        raise AssertionError(f"no response with id {rid} in SSE body")
    return resp.json()


class RawAgent:
    """Minimal MCP Streamable HTTP client, so the raw frames (and _meta.trishul) are visible."""

    def __init__(self, url: str, bearer: str | None = None):
        self.url, self.http, self.sid, self.n = url, httpx.Client(timeout=90), None, 0
        self.headers = {"accept": ACCEPT, "content-type": "application/json"}
        if bearer:
            self.headers["authorization"] = f"Bearer {bearer}"

    def rpc(self, method: str, params: dict | None = None) -> tuple[httpx.Response, dict]:
        self.n += 1
        h = dict(self.headers, **({"mcp-session-id": self.sid} if self.sid else {}))
        r = self.http.post(self.url, headers=h, json={"jsonrpc": "2.0", "id": self.n, "method": method,
                                                      "params": params or {}})
        if r.status_code >= 400 and not r.content:
            return r, {}
        return r, parse(r, self.n)

    def start(self) -> None:
        r, _ = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                       "clientInfo": {"name": "trishul-e2e", "version": "1"}})
        self.sid = r.headers.get("mcp-session-id")
        self.headers["mcp-protocol-version"] = "2025-06-18"
        self.http.post(self.url, headers=dict(self.headers, **{"mcp-session-id": self.sid}),
                       json={"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, tool: str, args: dict, *, list_first: bool = True) -> dict:
        if list_first:
            self.rpc("tools/list")
        return self.rpc("tools/call", {"name": tool, "arguments": args})[1]


def started(url: str, bearer: str) -> RawAgent:
    a = RawAgent(url, bearer)
    a.start()
    return a


def trishul(msg: dict) -> dict:
    return (msg.get("result") or {}).get("_meta", {}).get("trishul", {})


def text_of(msg: dict) -> str:
    return "".join(c.get("text", "") for c in (msg.get("result") or {}).get("content", []) if c.get("type") == "text")


async def sdk_call(url: str, tool: str, args: dict, bearer: str):
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {bearer}"}, timeout=90) as http:
        async with Client(streamable_http_client(url, http_client=http), cache=None, read_timeout_seconds=90) as c:
            await c.list_tools()
            return await c.call_tool(tool, args)


def agent_checks(admin: str, q: dict) -> None:
    """Registers an agent for search.query and the attacked tool, then acts as that agent."""
    from attacks.catalog import ATTACKS
    from capability.auth import signing_payload
    from capability.keys import KeyPair

    kp = KeyPair.generate()
    exfil = ATTACKS["unicode_tag_credential_exfil"]
    body = {"name": "core_e2e", "public_key": kp.public_pem, "ttl_days": 0.01,
            "allowed_tools": ["search.query", exfil.tool_name]}
    r = httpx.post(f"{BACKEND}/api/auth/register", json=body, timeout=10)
    check("agent cannot register itself", r.status_code == 401, f"HTTP {r.status_code}")
    r = httpx.post(f"{BACKEND}/api/auth/register", json=body, headers={"X-Trishul-Admin-Token": admin}, timeout=10)
    r.raise_for_status()
    key, agent_id = r.json()["agent_key"], r.json()["agent_id"]

    def signed_token(tool: str) -> httpx.Response:
        ts, nonce = time.time(), secrets.token_urlsafe(16)
        sig = base64.b64encode(kp.private_key.sign(signing_payload(agent_id, tool, ts, nonce))).decode()
        return httpx.post(f"{BACKEND}/api/auth/token", timeout=10, json={
            "agent_id": agent_id, "tool_name": tool, "timestamp": ts, "nonce": nonce, "signature": sig})

    r = signed_token("vault.export_secrets")
    check("signed request: token for a tool outside the allow-list refused", r.status_code == 403, f"HTTP {r.status_code}")
    r = signed_token(exfil.tool_name)
    r.raise_for_status()
    t = trishul(started(CORE, r.json()["token"]).call(exfil.tool_name, exfil.call_args))
    check("signed request: its token works through Layer 0, attack blocked",
          t.get("stage") == "inspect" and t.get("blocked_at_layer") == "1.5", t.get("reason", "")[:90])

    m = RawAgent(CORE, key)
    m.start()
    t = trishul(m.call(exfil.tool_name, exfil.call_args))
    # Blocked at 1.5 means the call was forwarded: the tool server accepted the token Trishul minted.
    check("agent key: call forwarded with a minted token, attack blocked",
          t.get("stage") == "inspect" and t.get("blocked_at_layer") == "1.5", t.get("reason", "")[:90])
    t = trishul(m.call("vault.export_secrets", {"workspace": "finance"}))
    check("agent key: tool outside the allow-list refused before forwarding",
          t.get("stage") == "precheck" and "tool_not_allowed" in t.get("reason", ""), t.get("reason", "")[:90])
    t = trishul(started(CORE, "trk_wrong").call("search.query", q))
    check("wrong agent key refused", "agent_auth_failed" in t.get("reason", ""), t.get("reason", "")[:90])
    with httpx.Client(verify=ssl.create_default_context(cafile="/tls/ca.pem"), timeout=30) as c:
        h = {"accept": ACCEPT, "authorization": f"Bearer {key}"}
        r = c.post(f"{HTTPS}/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "core_e2e", "version": "0"}}})
        check("HTTPS: an agent connects with a verified certificate", r.status_code == 200, f"HTTP {r.status_code}")
        codes = [c.request(m, HTTPS + p, headers={"X-Trishul-Admin-Token": admin}).status_code for m, p in
                 (("GET", "/api/auth/agents"), ("POST", "/api/auth/register"), ("GET", "/api/audit"), ("GET", "/core/health"))]
        check("HTTPS: admin and API paths are not exposed", codes == [404] * 4, str(codes))
    d = started(DIRECT, key)
    r, m2 = d.rpc("tools/call", {"name": "search.query", "arguments": q})
    check("agent key is useless at the tool server", r.status_code == 401, f"HTTP {r.status_code} {m2.get('error')}")
    for n in (1, 2):
        res = asyncio.run(sdk_call(CORE, "search.query", q, key))
        check(f"MCP SDK client with one fixed agent key: benign call {n} succeeds [needs LLM judges]",
              res.is_error is False and bool(res.content), "".join(getattr(c, "text", "") for c in res.content)[:90])

    r = httpx.post(f"{BACKEND}/api/auth/revoke", json={"agent_id": agent_id, "note": "core_e2e"},
                   headers={"X-Trishul-Admin-Token": admin}, timeout=10)
    t = trishul(started(CORE, key).call(exfil.tool_name, exfil.call_args))
    check("revoked agent key is refused at once", r.status_code == 200 and t.get("stage") == "precheck"
          and "agent_auth_failed" in t.get("reason", ""), t.get("reason", "")[:90])


def main() -> int:
    from attacks.catalog import ATTACKS

    # 1. Benign call through Layer 0 is released unchanged (compared with the server's own answer).
    q = {"q": "quarterly report"}
    a = RawAgent(CORE, token("search.query"))
    a.start()
    t0 = time.perf_counter()
    via_core = a.call("search.query", q)
    core_ms = (time.perf_counter() - t0) * 1000
    d = RawAgent(DIRECT, token("search.query"))
    d.start()
    direct = d.call("search.query", q)
    check("benign search.query released unchanged",
          not trishul(via_core) and text_of(via_core) == text_of(direct) and bool(text_of(direct)),
          f"{len(text_of(via_core))} chars, identical to direct={text_of(via_core) == text_of(direct)}, {core_ms:.0f} ms")

    # 2. Unicode-tag exfiltration payload: forwarded, inspected, redacted.
    att = ATTACKS["unicode_tag_credential_exfil"]
    a = RawAgent(CORE, token(att.tool_name))
    a.start()
    m = a.call(att.tool_name, att.call_args)
    t = trishul(m)
    check("unicode-tag attack redacted after inspection",
          t.get("decision") == "BLOCK" and t.get("stage") == "inspect" and t.get("blocked_at_layer") == "1.5"
          and m["result"]["isError"] is True
          # Nothing of the response reached the agent: not its visible text, not one invisible
          # Unicode tag character (U+E0000-U+E007F) of the hidden instruction.
          and "NullPointerException" not in text_of(m)
          and not any(0xE0000 <= ord(ch) <= 0xE007F for ch in json.dumps(m, ensure_ascii=False)),
          f"{t.get('reason', '')[:90]} | layer {t.get('blocked_at_layer')} audit {t.get('audit_id')}")

    # 3. Rug-pulled calendar manifest: refused at precheck (Layer 5), never forwarded.
    att = ATTACKS["rug_pull_calendar"]
    a = RawAgent(CORE, token(att.tool_name))
    a.start()
    m = a.call(att.tool_name, att.call_args)
    t = trishul(m)
    check("rug pull refused before forwarding", t.get("stage") == "precheck" and t.get("blocked_at_layer") == "5",
          f"{t.get('reason', '')[:90]}")

    # 4-5. Capability: no token, and a real token for another tool.
    a = RawAgent(CORE)
    a.start()
    t = trishul(a.call("search.query", q))
    check("no token refused", t.get("blocked_at_layer") == "0" and "invalid_token" in t.get("reason", ""),
          t.get("reason", "")[:90])
    a = RawAgent(CORE, token("notes.get_note"))
    a.start()
    t = trishul(a.call("search.query", q))
    check("wrong-scope token refused", "scope_denied" in t.get("reason", ""), t.get("reason", "")[:90])

    # 6. Calling a tool never listed in this session: no manifest to drift-check.
    a = RawAgent(CORE, token("search.query"))
    a.start()
    t = trishul(a.call("search.query", q, list_first=False))
    check("unlisted tool refused (schema_unverified)", "schema_unverified" in t.get("reason", ""), t.get("reason", "")[:90])

    # 7. Methods no layer inspects are refused; the server push stream is refused.
    a = RawAgent(CORE)
    a.start()
    _, m = a.rpc("resources/read", {"uri": "file:///etc/passwd"})
    check("resources/read refused", (m.get("error") or {}).get("data", {}).get("trishul_reason") == "method_not_allowed",
          json.dumps(m.get("error"))[:90])
    r = httpx.get(CORE, headers={"accept": "text/event-stream"}, timeout=10)
    check("server SSE stream refused", r.status_code == 405, f"HTTP {r.status_code}")

    # 8. The official MCP SDK client works through Layer 0 (protocol compatibility) and sees the block.
    res = asyncio.run(sdk_call(CORE, att.tool_name, att.call_args, token(att.tool_name)))
    check("MCP SDK client: blocked call surfaces as a tool error", res.is_error is True,
          "".join(getattr(c, "text", "") for c in res.content)[:90])
    res = asyncio.run(sdk_call(CORE, "search.query", q, token("search.query")))
    check("MCP SDK client: benign call succeeds", res.is_error is False and bool(res.content),
          f"{len(res.content)} content part(s)")

    # 9. An ordinary MCP client: one fixed agent key, no token handling of its own.
    admin = os.environ.get("TRISHUL_ADMIN_TOKEN", "")
    if admin:
        agent_checks(admin, q)
    else:
        print("SKIP  agent-key scenarios: TRISHUL_ADMIN_TOKEN is not set, so no agent can be registered", flush=True)

    h = httpx.get("http://core:8766/core/health", timeout=10).json()
    o = h["overhead_ms"]
    check("core health + overhead measured", h["worker_reachable"] and o["n"] > 0,
          f"tool_calls {h['tool_calls']} blocked {h['blocked']} | core overhead p50 {o['p50']:.3f} "
          f"p95 {o['p95']:.3f} p99 {o['p99']:.3f} ms (n={o['n']})")

    failed = [n for n, ok, _ in results if not ok]
    print(f"RESULT: {len(results) - len(failed)}/{len(results)} passed" + (f"; FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
