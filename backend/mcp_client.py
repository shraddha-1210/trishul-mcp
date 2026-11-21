"""MCP client side of the backend: fetch a tool's live manifest, and call it.

Two separate short sessions on purpose: the manifest is fetched, Layer 5 judges
it, and only then is a second session opened to forward the call. A call that
Layer 5 blocks is therefore never sent to the server.

The SDK's client-side response cache is disabled (cache=None): a cached
tools/list would hide a rug pull from Layer 5.

Any transport/protocol failure raises ToolServerError. The backend reports it
as HTTP 502; it is not a security verdict, since nothing was inspected.

tools/call carries a capability token (`Authorization: Bearer ...`). A tool server that
refuses the token answers HTTP 401 or 403; that raises CapabilityDenied with the status
and the server's reason, which IS a security outcome (the Capability Layer held).
"""
from __future__ import annotations

import json
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import anyio
import httpx
import httpx2  # the mcp SDK's HTTP transport is built on httpx2, not httpx
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

DEFAULT_URL = "http://127.0.0.1:8765/mcp"
TIMEOUT_S = 10.0
_TRANSPORT_ERRORS = (httpx2.HTTPError, httpx.HTTPError, MCPError, TimeoutError)

T = TypeVar("T")


def server_url() -> str:
    return os.environ.get("TRISHUL_MCP_URL", DEFAULT_URL)


class ToolServerError(RuntimeError):
    """The MCP server could not be reached, or the tool call itself failed."""


class CapabilityDenied(RuntimeError):
    """The tool server refused the capability token presented with a tools/call."""

    def __init__(self, status: int, reason: str, detail: str, tool_name: str):
        super().__init__(f"tool server refused {tool_name!r}: HTTP {status} {reason} ({detail})")
        self.status, self.reason, self.detail, self.tool_name = status, reason, detail, tool_name


async def _session(fn: Callable[[Client], Awaitable[T]], url: str) -> T:
    try:
        with anyio.fail_after(TIMEOUT_S):
            async with Client(url, cache=None, read_timeout_seconds=TIMEOUT_S) as client:
                return await fn(client)
    except _TRANSPORT_ERRORS as e:
        raise ToolServerError(f"MCP server {url} unavailable: {e!r}") from e
    except BaseExceptionGroup as eg:  # the SDK's task group wraps transport errors
        _, rest = eg.split(_TRANSPORT_ERRORS)
        if rest is not None:
            raise
        raise ToolServerError(f"MCP server {url} unavailable: {eg.exceptions[0]!r}") from eg


async def fetch_manifest(tool_name: str, url: str | None = None) -> tuple[dict, float]:
    """tools/list, then pick one tool. Returns (manifest, latency_ms)."""
    url = url or server_url()
    t0 = time.perf_counter()

    async def list_tools(client: Client):
        return (await client.list_tools()).tools

    tools = await _session(list_tools, url)
    for t in tools:
        if t.name == tool_name:
            manifest = {"name": t.name, "description": t.description or "",
                        "inputSchema": t.input_schema}
            return manifest, (time.perf_counter() - t0) * 1000
    raise ToolServerError(f"tool {tool_name!r} is not listed by MCP server {url}")


async def call_tool(tool_name: str, arguments: dict[str, Any], url: str | None = None, *,
                    token: str | None = None) -> tuple[str, float]:
    """tools/call, presenting `token` as the capability token. Returns (concatenated text
    content, latency_ms). Raises CapabilityDenied if the server answers 401 or 403, and
    ToolServerError if the result carries media (use call_tool_full for that)."""
    text, media, ms = await call_tool_full(tool_name, arguments, url, token=token)
    if media:
        raise ToolServerError(f"tool {tool_name!r} returned non-text content (unsupported here)")
    return text, ms


async def call_tool_full(tool_name: str, arguments: dict[str, Any], url: str | None = None, *,
                         token: str | None = None) -> tuple[str, list[dict], float]:
    """Like call_tool, but image and audio content parts are returned too, as
    [{"part_id", "kind", "mime_type", "data" (base64)}], for Layer 1. Any other content type
    (embedded resources, links) is still refused."""
    url = url or server_url()
    t0 = time.perf_counter()
    refusal: dict[str, Any] = {}

    async def on_response(response: httpx2.Response) -> None:
        # The SDK reports a non-2xx answer as a generic MCPError; keep the status and reason.
        if response.status_code in (401, 403) and not refusal:
            raw = await response.aread()
            try:
                body = json.loads(raw)
            except ValueError:
                body = {}
            if not isinstance(body, dict):
                body = {}
            refusal.update(status=response.status_code,
                           reason=str(body.get("error", "refused")),
                           detail=str(body.get("detail", "")))

    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with anyio.fail_after(TIMEOUT_S):
            async with httpx2.AsyncClient(headers=headers, timeout=TIMEOUT_S,
                                          event_hooks={"response": [on_response]}) as http:
                async with Client(streamable_http_client(url, http_client=http), cache=None,
                                  read_timeout_seconds=TIMEOUT_S) as client:
                    result = await client.call_tool(tool_name, arguments)
    except _TRANSPORT_ERRORS as e:
        if refusal:
            raise CapabilityDenied(tool_name=tool_name, **refusal) from e
        raise ToolServerError(f"MCP server {url} unavailable: {e!r}") from e
    except BaseExceptionGroup as eg:  # the SDK's task group wraps transport errors
        _, rest = eg.split(_TRANSPORT_ERRORS)
        if rest is not None:
            raise
        if refusal:
            raise CapabilityDenied(tool_name=tool_name, **refusal) from eg
        raise ToolServerError(f"MCP server {url} unavailable: {eg.exceptions[0]!r}") from eg
    texts = [c.text for c in result.content if getattr(c, "type", None) == "text"]
    if result.is_error:
        raise ToolServerError(f"tool {tool_name!r} returned an error: {' '.join(texts)}")
    media = [{"part_id": f"{c.type}-{i}", "kind": c.type, "mime_type": c.mime_type, "data": c.data}
             for i, c in enumerate(result.content) if getattr(c, "type", None) in ("image", "audio")]
    if len(texts) + len(media) != len(result.content):
        raise ToolServerError(f"tool {tool_name!r} returned unsupported content (only text, image, audio)")
    return "".join(texts), media, (time.perf_counter() - t0) * 1000
