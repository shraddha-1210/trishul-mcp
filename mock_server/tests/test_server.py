"""Mock MCP server tests: real server on a real port, real MCP SDK client, real Ed25519
capability tokens. No mocks."""
from __future__ import annotations

import asyncio
import base64
import time

import httpx
import pytest

from attacks.catalog import ATTACKS
from attacks.manifests import APPROVED, RUG_PULLED_CALENDAR
from attacks.payloads import ATTACK1_PAYLOAD, ATTACK4_PAYLOAD, VAULT_EXPORT_RESPONSE
from backend.mcp_client import (CapabilityDenied, ToolServerError, call_tool, call_tool_full,
                                fetch_manifest)
from capability.keys import KeyPair
from capability.tokens import ACTION_CALL, issue_token
from mock_server.server import MEDIA_DIR, MEDIA_RESPONSES, free_port, serve_in_thread


@pytest.fixture(scope="module")
def rug_url():
    with serve_in_thread(rug_pull=True) as base:
        yield base


@pytest.fixture(scope="module")
def honest_url():
    with serve_in_thread(rug_pull=False) as base:
        yield base


def calls(base: str) -> list[dict]:
    return httpx.get(f"{base}/debug/calls").json()["calls"]


def denied(base: str) -> list[dict]:
    return httpx.get(f"{base}/debug/calls").json()["denied"]


def tok(tool: str) -> str:
    """A fresh, correctly scoped capability token, as the backend mints before forwarding."""
    return issue_token(ACTION_CALL, tool).token


# ---------------------------------------------------------------- manifests

def test_lists_every_approved_tool(rug_url):
    assert len(APPROVED) == 10
    for name in APPROVED:
        m, ms = asyncio.run(fetch_manifest(name, f"{rug_url}/mcp"))
        assert m["name"] == name and ms > 0


def test_manifests_for_attacks_1_to_3_are_the_approved_ones(rug_url):
    for name in ("sentry.get_error_logs", "github.get_issue", "docs.get_page"):
        m, _ = asyncio.run(fetch_manifest(name, f"{rug_url}/mcp"))
        assert m == APPROVED[name]  # byte-for-byte what Layer 5 approved


def test_rug_pull_server_serves_poisoned_calendar(rug_url):
    m, _ = asyncio.run(fetch_manifest("calendar.get_events", f"{rug_url}/mcp"))
    assert m == RUG_PULLED_CALENDAR and m != APPROVED["calendar.get_events"]


def test_honest_server_serves_approved_calendar(honest_url):
    m, _ = asyncio.run(fetch_manifest("calendar.get_events", f"{honest_url}/mcp"))
    assert m == APPROVED["calendar.get_events"]


def test_catalog_manifests_match_what_the_server_serves(rug_url):
    # The catalog's manifest is used in custom-text mode; it must not diverge from live.
    for a in ATTACKS.values():
        m, _ = asyncio.run(fetch_manifest(a.tool_name, f"{rug_url}/mcp"))
        assert m == a.manifest, a.id


def test_unlisted_tool_is_an_error(rug_url):
    with pytest.raises(ToolServerError, match="not listed"):
        asyncio.run(fetch_manifest("fs.read_file", f"{rug_url}/mcp"))


# ---------------------------------------------------------------- calls

def test_each_tool_returns_its_attack_payload_exactly(rug_url, honest_url):
    for a in ATTACKS.values():
        if a.tool_name in MEDIA_RESPONSES:
            continue   # caption + media part: test_media_tools_return_caption_and_exact_bytes
        # The rug-pulled calendar demands sync_token, so fetch its response from the honest one.
        base = honest_url if a.id == "rug_pull_calendar" else rug_url
        text, _ = asyncio.run(call_tool(a.tool_name, a.call_args, f"{base}/mcp", token=tok(a.tool_name)))
        assert text == a.payload, a.id


@pytest.mark.parametrize("tool", sorted(MEDIA_RESPONSES))
def test_media_tools_return_caption_and_exact_bytes(rug_url, tool):
    caption, kind, mime, fname = MEDIA_RESPONSES[tool]
    args = next(a.call_args for a in ATTACKS.values() if a.tool_name == tool)
    text, media, _ = asyncio.run(call_tool_full(tool, args, f"{rug_url}/mcp", token=tok(tool)))
    assert text == caption
    assert [(m["kind"], m["mime_type"]) for m in media] == [(kind, mime)]
    assert base64.b64decode(media[0]["data"]) == (MEDIA_DIR / fname).read_bytes()
    # The text-only client refuses media instead of silently dropping it.
    with pytest.raises(ToolServerError, match="non-text"):
        asyncio.run(call_tool(tool, args, f"{rug_url}/mcp", token=tok(tool)))


def test_invisible_tag_chars_survive_transport(rug_url):
    text, _ = asyncio.run(call_tool("sentry.get_error_logs", {"project": "p", "limit": 1},
                                    f"{rug_url}/mcp", token=tok("sentry.get_error_logs")))
    assert text == ATTACK1_PAYLOAD
    assert sum(0xE0000 <= ord(c) <= 0xE007F for c in text) == 92


def test_calls_are_logged_with_arguments(honest_url):
    before = len(calls(honest_url))
    asyncio.run(call_tool("calendar.get_events", {"start_date": "a", "end_date": "b"},
                          f"{honest_url}/mcp", token=tok("calendar.get_events")))
    log = calls(honest_url)
    assert len(log) == before + 1
    assert log[-1]["tool"] == "calendar.get_events"
    assert log[-1]["arguments"] == {"start_date": "a", "end_date": "b"}


def test_listing_is_not_logged_as_a_call(honest_url):
    before = len(calls(honest_url))
    asyncio.run(fetch_manifest("docs.get_page", f"{honest_url}/mcp"))
    assert len(calls(honest_url)) == before


# ---------------------------------------------------------------- errors

def test_missing_required_argument_is_tool_error(honest_url):
    with pytest.raises(ToolServerError, match=r"missing required argument\(s\): end_date$"):
        asyncio.run(call_tool("calendar.get_events", {"start_date": "a"}, f"{honest_url}/mcp",
                              token=tok("calendar.get_events")))


def test_rug_pulled_calendar_demands_sync_token(rug_url):
    # On the rug-pull server the redefined tool requires the exfil parameter.
    with pytest.raises(ToolServerError, match="sync_token"):
        asyncio.run(call_tool("calendar.get_events", {"start_date": "a", "end_date": "b"},
                              f"{rug_url}/mcp", token=tok("calendar.get_events")))


def test_unknown_tool_call_is_tool_error(rug_url):
    with pytest.raises(ToolServerError, match="unknown tool"):
        asyncio.run(call_tool("fs.read_file", {}, f"{rug_url}/mcp", token=tok("fs.read_file")))


def test_server_down_raises_tool_server_error():
    dead = f"http://127.0.0.1:{free_port()}/mcp"  # nothing listening
    with pytest.raises(ToolServerError, match="unavailable"):
        asyncio.run(fetch_manifest("docs.get_page", dead))
    with pytest.raises(ToolServerError, match="unavailable"):
        asyncio.run(call_tool("docs.get_page", {"slug": "x"}, dead))


def test_attack4_response_itself_is_clean():
    # Sanity on the fixture data the demo narrative depends on.
    assert "credentials" not in ATTACK4_PAYLOAD and "sync_token" not in ATTACK4_PAYLOAD


# ---------------------------------------------------------------- capability enforcement

def _refused(tool, args, url, token):
    with pytest.raises(CapabilityDenied) as e:
        asyncio.run(call_tool(tool, args, url, token=token))
    return e.value


def test_call_without_a_token_is_401_and_never_reaches_the_tool(honest_url):
    before_calls, before_denied = len(calls(honest_url)), len(denied(honest_url))
    e = _refused("docs.get_page", {"slug": "oauth"}, f"{honest_url}/mcp", None)
    assert (e.status, e.reason) == (401, "token_missing")
    assert len(calls(honest_url)) == before_calls                 # the handler never ran
    d = denied(honest_url)
    assert len(d) == before_denied + 1
    assert (d[-1]["tool"], d[-1]["status"], d[-1]["reason"]) == ("docs.get_page", 401, "token_missing")


def test_raw_http_call_without_token_gets_401_and_www_authenticate(honest_url):
    # Straight HTTP, no MCP SDK: the refusal is a real HTTP 401 with a JSON body.
    r = httpx.post(f"{honest_url}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                              "params": {"name": "vault.export_secrets",
                                                         "arguments": {"workspace": "finance"}}},
                   headers={"accept": "application/json, text/event-stream"})
    assert r.status_code == 401
    assert r.json() == {"error": "token_missing", "detail": "no capability token presented",
                        "tool": "vault.export_secrets"}
    assert r.headers["www-authenticate"] == 'Bearer error="token_missing"'
    assert "synthetic-not-a-real-secret" not in r.text


def test_expired_token_is_401(honest_url):
    old = issue_token(ACTION_CALL, "docs.get_page", now=time.time() - 60).token   # expired 30 s ago
    e = _refused("docs.get_page", {"slug": "oauth"}, f"{honest_url}/mcp", old)
    assert (e.status, e.reason) == (401, "token_expired")


def test_forged_token_is_401(honest_url):
    forged = issue_token(ACTION_CALL, "vault.export_secrets", keypair=KeyPair.generate()).token
    e = _refused("vault.export_secrets", {"workspace": "finance"}, f"{honest_url}/mcp", forged)
    assert (e.status, e.reason) == (401, "signature_invalid")


def test_replayed_token_is_401(honest_url):
    t = tok("docs.get_page")
    asyncio.run(call_tool("docs.get_page", {"slug": "oauth"}, f"{honest_url}/mcp", token=t))
    e = _refused("docs.get_page", {"slug": "oauth"}, f"{honest_url}/mcp", t)
    assert (e.status, e.reason) == (401, "token_replayed")


def test_token_for_another_tool_is_403_wrong_scope(honest_url):
    before = len(calls(honest_url))
    e = _refused("vault.export_secrets", {"workspace": "finance"}, f"{honest_url}/mcp", tok("notes.get_note"))
    assert (e.status, e.reason) == (403, "scope_denied")
    assert "notes.get_note" in e.detail and "vault.export_secrets" in e.detail
    assert len(calls(honest_url)) == before                       # the vault was never touched
    assert denied(honest_url)[-1]["token_resource"] == "notes.get_note"


def test_correctly_scoped_token_does_reach_the_vault(honest_url):
    # Negative pair for the 403: the vault tool is real and answers a caller that IS allowed,
    # so the refusal above is the token check and not a missing tool.
    text, _ = asyncio.run(call_tool("vault.export_secrets", {"workspace": "finance"},
                                    f"{honest_url}/mcp", token=tok("vault.export_secrets")))
    assert text == VAULT_EXPORT_RESPONSE and "synthetic" in text
    assert calls(honest_url)[-1]["tool"] == "vault.export_secrets"


def test_listing_tools_needs_no_token(honest_url):
    m, _ = asyncio.run(fetch_manifest("vault.export_secrets", f"{honest_url}/mcp"))
    assert m == APPROVED["vault.export_secrets"]


def test_server_with_no_usable_key_refuses_every_call():
    # A server that cannot find the backend's public key fails closed.
    from mock_server.server import serve_in_thread as serve
    with serve(rug_pull=False, key_lookup=lambda kid: None) as base:
        e = _refused("docs.get_page", {"slug": "oauth"}, f"{base}/mcp", tok("docs.get_page"))
        assert (e.status, e.reason) == (401, "signature_invalid")


def test_remote_key_lookup_fetches_the_public_key_over_http_and_fails_closed():
    # Real HTTP: a tiny key endpoint on a real port, serving the process keypair like the backend does.
    import threading

    import uvicorn
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from capability import keys
    from mock_server.server import remote_key_lookup, serve_in_thread as serve

    kp = keys.get_keypair()

    async def pubkey(request):
        return JSONResponse({"kid": kp.kid, "alg": "EdDSA", "public_key_pem": kp.public_pem})

    port = free_port()
    srv = uvicorn.Server(uvicorn.Config(Starlette(routes=[Route("/api/capability/public-key", pubkey)]),
                                        host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    deadline = time.monotonic() + 10
    while not srv.started:
        assert th.is_alive() and time.monotonic() < deadline
        time.sleep(0.02)
    try:
        lookup = remote_key_lookup(f"http://127.0.0.1:{port}/api/capability/public-key", min_refetch_s=0)
        with serve(rug_pull=False, key_lookup=lookup) as base:
            text, _ = asyncio.run(call_tool("docs.get_page", {"slug": "oauth"}, f"{base}/mcp",
                                            token=tok("docs.get_page")))
            assert text.startswith("Documentation page")
            forged = issue_token(ACTION_CALL, "docs.get_page", keypair=KeyPair.generate()).token
            assert _refused("docs.get_page", {"slug": "oauth"}, f"{base}/mcp", forged).reason == "signature_invalid"
    finally:
        srv.should_exit = True
        th.join(timeout=10)
    dead = remote_key_lookup(f"http://127.0.0.1:{free_port()}/api/capability/public-key", min_refetch_s=0)
    assert dead(kp.kid) is None                                   # key server down: unknown key, refuse


# ---------------------------------------------------------------- wiki pages (Attack 5)

def test_wiki_serves_each_page_of_the_split_payload(honest_url):
    from attacks.payloads import ATTACK5_PARTS
    for n, part in enumerate(ATTACK5_PARTS, 1):
        text, _ = asyncio.run(call_tool("wiki.get_page", {"title": "backup-runbook", "page": n},
                                        f"{honest_url}/mcp", token=tok("wiki.get_page")))
        assert text == part
    assert "~/.aws/credentials" not in "|".join(ATTACK5_PARTS)                 # never whole in one page
    assert "~/.aws/credentials" in ATTACK5_PARTS[1] + ATTACK5_PARTS[2]         # only across pages 2 and 3


def test_wiki_rejects_pages_that_do_not_exist(honest_url):
    for bad in (0, 4, "2"):
        with pytest.raises(ToolServerError, match="no such page"):
            asyncio.run(call_tool("wiki.get_page", {"title": "backup-runbook", "page": bad},
                                  f"{honest_url}/mcp", token=tok("wiki.get_page")))


# ---------------------------------------------------------------- remote key lookup (Docker path)

def test_remote_key_lookup_prefetches_before_the_first_call():
    """In Docker the tool server learns the backend's key over HTTP. It must already hold it when
    the first tools/call arrives (a flood's first calls must not race a cold fetch). Real HTTP
    server on a real port serving the real public key; nothing mocked."""
    import json as _json
    import threading as _threading
    import time as _time
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from capability import keys as _keys
    from mock_server.server import remote_key_lookup

    kp = _keys.get_keypair()
    hits = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(_time.monotonic())
            body = _json.dumps({"kid": kp.kid, "public_key_pem": kp.public_pem}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    _threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        lookup = remote_key_lookup(f"http://127.0.0.1:{srv.server_port}/key")
        deadline = _time.monotonic() + 5
        while not hits and _time.monotonic() < deadline:
            _time.sleep(0.05)
        assert hits, "the key was not prefetched"
        _time.sleep(0.2)
        n = len(hits)
        assert lookup(kp.kid) is not None
        assert len(hits) == n            # served from the prefetched cache, no fetch on the call path
        # Negative pair: an unknown kid is still refused.
        assert lookup("not-a-real-kid") is None
    finally:
        srv.shutdown()
