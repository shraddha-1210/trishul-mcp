"""Trishul RW2 — capture real MCP server manifests (the tools/list response).

The "manifest" L5 compares is what a server returns to `initialize` +
`tools/list`, so that is what gets recorded: each server is started over stdio
inside a disposable Docker container (--rm, no host mounts, no real
credentials, dummy env vars only), sent exactly those two requests, and torn
down. No tool is ever called.

Versions are pinned so a re-run captures the same manifest. Output:
data/raw/mcp_manifests/<slug>_v1.json plus a capture log; a server that will
not start or list tools without real credentials is recorded as a failure,
never substituted.

Run: python tools/capture_mcp_manifests.py [--only slug ...]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "raw" / "mcp_manifests"
NODE_IMAGE = "node:22-bookworm-slim"
UV_IMAGE = "ghcr.io/astral-sh/uv:python3.12-bookworm-slim"
DUMMY = "dummy-not-a-real-credential"
PROTOCOL = "2025-06-18"
TIMEOUT_S = 240

# Placeholder credentials so servers that check for a variable at start-up get far
# enough to answer tools/list. None of these authenticate anything.
DUMMY_ENV = {k: DUMMY for k in (
    "GITHUB_PERSONAL_ACCESS_TOKEN", "GITLAB_PERSONAL_ACCESS_TOKEN", "SLACK_BOT_TOKEN",
    "BRAVE_API_KEY", "GOOGLE_MAPS_API_KEY", "FIRECRAWL_API_KEY", "EXA_API_KEY",
    "TAVILY_API_KEY", "PERPLEXITY_API_KEY", "NOTION_TOKEN", "SENTRY_ACCESS_TOKEN",
    "HEROKU_API_KEY", "PRIVATE_APP_ACCESS_TOKEN", "APIFY_TOKEN", "FIGMA_API_KEY",
    "TWENTY_FIRST_API_KEY", "API_KEY", "EVERART_API_KEY", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "SUPABASE_ACCESS_TOKEN", "BROWSERBASE_API_KEY",
    "BROWSERBASE_PROJECT_ID", "NEON_API_KEY", "ANTHROPIC_API_KEY", "MYSQL_PASS",
)}
DUMMY_ENV.update({
    "SLACK_TEAM_ID": "T00000000", "AWS_REGION": "us-east-1", "MYSQL_HOST": "127.0.0.1",
    "MYSQL_USER": "dummy", "MYSQL_DB": "dummy", "ES_URL": "http://127.0.0.1:9200",
    "ES_API_KEY": DUMMY, "QDRANT_URL": "http://127.0.0.1:6333", "COLLECTION_NAME": "dummy",
    "MDB_MCP_CONNECTION_STRING": "mongodb://127.0.0.1:27017/dummy",
    "GDRIVE_CREDENTIALS_PATH": "/tmp/gdrive-creds.json", "FASTMCP_LOG_LEVEL": "ERROR",
    # mcp-server-git imports GitPython, which aborts when the slim image has no git binary;
    # tools/list never runs git.
    "GIT_PYTHON_REFRESH": "quiet",
})
# Extra `uvx --with` pins for archived packages whose unpinned deps have since broken them.
UVX_WITH = {"mcp-server-sqlite": ["mcp[cli]>=1.6,<1.10", "pydantic<2.11"],  # mcp>=1.10 dropped Server.list_resources
            "mcp-server-sentry": ["httpx", "mcp<1.10", "pydantic<2.11"]}  # 2025.1.14: undeclared httpx; McpError renamed later

# slug, tier, launcher (npx | uvx | image), package, version, extra args, repo
# tier: official_reference = modelcontextprotocol/servers (active);
#       official_reference_archived = modelcontextprotocol/servers-archived;
#       vendor_official = published by the vendor of the service it wraps;
#       community = third-party.
SERVERS = [
    ("mcp-everything", "official_reference", "npx", "@modelcontextprotocol/server-everything", "2.1.0", [], "modelcontextprotocol/servers"),
    ("mcp-fetch", "official_reference", "uvx", "mcp-server-fetch", "2026.10.28", [], "modelcontextprotocol/servers"),
    ("mcp-filesystem", "official_reference", "npx", "@modelcontextprotocol/server-filesystem", "2.1.0", ["/tmp"], "modelcontextprotocol/servers"),
    ("mcp-git", "official_reference", "uvx", "mcp-server-git", "2026.10.28", [], "modelcontextprotocol/servers"),
    ("mcp-memory", "official_reference", "npx", "@modelcontextprotocol/server-memory", "2.0.1", [], "modelcontextprotocol/servers"),
    ("mcp-sequential-thinking", "official_reference", "npx", "@modelcontextprotocol/server-sequential-thinking", "2.0.0", [], "modelcontextprotocol/servers"),
    ("mcp-time", "official_reference", "uvx", "mcp-server-time", "2026.10.28", [], "modelcontextprotocol/servers"),
    ("mcp-github-archived", "official_reference_archived", "npx", "@modelcontextprotocol/server-github", "2025.4.8", [], "modelcontextprotocol/servers-archived"),
    ("mcp-gitlab", "official_reference_archived", "npx", "@modelcontextprotocol/server-gitlab", "2025.4.25", [], "modelcontextprotocol/servers-archived"),
    ("mcp-postgres", "official_reference_archived", "npx", "@modelcontextprotocol/server-postgres", "0.6.2", ["postgresql://dummy@127.0.0.1/dummy"], "modelcontextprotocol/servers-archived"),
    ("mcp-sqlite", "official_reference_archived", "uvx", "mcp-server-sqlite", "2025.4.25", ["--db-path", "/tmp/dummy.db"], "modelcontextprotocol/servers-archived"),
    ("mcp-slack", "official_reference_archived", "npx", "@modelcontextprotocol/server-slack", "2025.4.25", [], "modelcontextprotocol/servers-archived"),
    ("mcp-brave-search", "official_reference_archived", "npx", "@modelcontextprotocol/server-brave-search", "0.6.2", [], "modelcontextprotocol/servers-archived"),
    ("mcp-google-maps", "official_reference_archived", "npx", "@modelcontextprotocol/server-google-maps", "0.6.2", [], "modelcontextprotocol/servers-archived"),
    ("mcp-puppeteer", "official_reference_archived", "npx", "@modelcontextprotocol/server-puppeteer", "2025.5.12", [], "modelcontextprotocol/servers-archived"),
    ("mcp-redis", "official_reference_archived", "npx", "@modelcontextprotocol/server-redis", "2025.4.25", ["redis://127.0.0.1:6379"], "modelcontextprotocol/servers-archived"),
    ("mcp-gdrive", "official_reference_archived", "npx", "@modelcontextprotocol/server-gdrive", "2025.1.14", [], "modelcontextprotocol/servers-archived"),
    ("mcp-aws-kb-retrieval", "official_reference_archived", "npx", "@modelcontextprotocol/server-aws-kb-retrieval", "0.6.2", [], "modelcontextprotocol/servers-archived"),
    ("mcp-everart", "official_reference_archived", "npx", "@modelcontextprotocol/server-everart", "0.6.2", [], "modelcontextprotocol/servers-archived"),
    ("mcp-sentry-archived", "official_reference_archived", "uvx", "mcp-server-sentry", "2025.1.14", ["--auth-token", DUMMY], "modelcontextprotocol/servers-archived"),
    ("github-mcp-server", "vendor_official", "image", "ghcr.io/github/github-mcp-server", "latest", ["stdio"], "github/github-mcp-server"),
    ("playwright-mcp", "vendor_official", "npx", "@playwright/mcp", "0.0.84", [], "microsoft/playwright-mcp"),
    ("context7", "vendor_official", "npx", "@upstash/context7-mcp", "4.5.0", [], "upstash/context7"),
    ("notion", "vendor_official", "npx", "@notionhq/notion-mcp-server", "2.6.1", [], "makenotion/notion-mcp-server"),
    ("stripe", "vendor_official", "npx", "@stripe/mcp", "0.3.3", ["--tools=all", "--api-key=sk_test_" + "0" * 24], "stripe/agent-toolkit"),
    ("firecrawl", "vendor_official", "npx", "firecrawl-mcp", "3.36.0", [], "mendableai/firecrawl-mcp-server"),
    ("exa", "vendor_official", "npx", "exa-mcp-server", "3.4.3", [], "exa-labs/exa-mcp-server"),
    ("supabase", "vendor_official", "npx", "@supabase/mcp-server-supabase", "0.15.0", [], "supabase-community/supabase-mcp"),
    ("sentry", "vendor_official", "npx", "@sentry/mcp-server", "0.42.0", [], "getsentry/sentry-mcp"),
    ("heroku", "vendor_official", "npx", "@heroku/mcp-server", "1.2.13", [], "heroku/heroku-mcp-server"),
    ("hubspot", "vendor_official", "npx", "@hubspot/mcp-server", "0.4.0", [], "HubSpot/mcp-server"),
    ("browserbase", "vendor_official", "npx", "@browserbasehq/mcp", "3.0.0", [], "browserbase/mcp-server-browserbase"),
    ("elasticsearch", "vendor_official", "npx", "@elastic/mcp-server-elasticsearch", "0.3.1", [], "elastic/mcp-server-elasticsearch"),
    ("neon", "vendor_official", "npx", "@neondatabase/mcp-server-neon", "0.6.5", ["start", DUMMY], "neondatabase/mcp-server-neon"),
    ("mongodb", "vendor_official", "npx", "mongodb-mcp-server", "3.2.2", [], "mongodb-js/mongodb-mcp-server"),
    ("twilio", "vendor_official", "npx", "@twilio-alpha/mcp", "0.7.0", ["AC" + "0" * 32 + "/SK" + "0" * 32 + ":" + DUMMY], "twilio-labs/mcp"),
    ("apify", "vendor_official", "npx", "@apify/actors-mcp-server", "0.20.1", [], "apify/actors-mcp-server"),
    ("tavily", "vendor_official", "npx", "tavily-mcp", "0.2.22", [], "tavily-ai/tavily-mcp"),
    ("perplexity", "vendor_official", "npx", "@perplexity-ai/mcp-server", "1.3.0", [], "perplexityai/modelcontextprotocol"),
    ("aws-documentation", "vendor_official", "uvx", "awslabs.aws-documentation-mcp-server", "1.2.4", [], "awslabs/mcp"),
    ("cloudflare", "vendor_official", "npx", "@cloudflare/mcp-server-cloudflare", "0.2.0", ["run", DUMMY], "cloudflare/mcp-server-cloudflare"),
    ("qdrant", "vendor_official", "uvx", "mcp-server-qdrant", "0.8.1", [], "qdrant/mcp-server-qdrant"),
    ("desktop-commander", "community", "npx", "@wonderwhy-er/desktop-commander", "0.3.1", [], "wonderwhy-er/DesktopCommanderMCP"),
    ("executeautomation-playwright", "community", "npx", "@executeautomation/playwright-mcp-server", "1.0.12", [], "executeautomation/mcp-playwright"),
    ("figma-context", "community", "npx", "figma-developer-mcp", "0.13.2", ["--stdio"], "GLips/Figma-Context-MCP"),
    ("youtube-transcript", "community", "npx", "@kimtaeyoon83/mcp-server-youtube-transcript", "0.1.1", [], "kimtaeyoon83/mcp-server-youtube-transcript"),
    ("mysql", "community", "npx", "@benborla29/mcp-server-mysql", "2.0.9", [], "benborla/mcp-server-mysql"),
    ("blender", "community", "uvx", "blender-mcp", "2.0.0", [], "ahujasid/blender-mcp"),
    ("duckduckgo", "community", "uvx", "duckduckgo-mcp-server", "0.7.0", [], "nickclyde/duckduckgo-mcp-server"),
    ("arxiv", "community", "uvx", "arxiv-mcp-server", "0.8.2", [], "blazickjp/arxiv-mcp-server"),
    ("kubernetes", "community", "npx", "mcp-server-kubernetes", "4.2.1", [], "Flux159/mcp-server-kubernetes"),
    ("browser-tools", "community", "npx", "@agentdeskai/browser-tools-mcp", "2.0.4", [], "AgentDeskAI/browser-tools-mcp"),
    ("magic-21st", "community", "npx", "@21st-dev/magic", "0.2.3", [], "21st-dev/magic-mcp"),
    ("task-master", "community", "npx", "task-master-ai", "0.43.1", [], "eyaltoledano/claude-task-master"),
    # Buffer added 2026-11-06 toward the 50-server target (versions = registry latest that day).
    ("chrome-devtools", "vendor_official", "npx", "chrome-devtools-mcp", "1.12.0", [], "ChromeDevTools/chrome-devtools-mcp"),
    ("circleci", "vendor_official", "npx", "@circleci/mcp-server-circleci", "0.20.0", [], "CircleCI-Public/mcp-server-circleci"),
    ("pinecone", "vendor_official", "npx", "@pinecone-database/mcp", "0.4.0", [], "pinecone-io/pinecone-mcp"),
    ("shopify-dev", "vendor_official", "npx", "@shopify/dev-mcp", "1.18.0", [], "Shopify/dev-mcp"),
    ("markitdown", "vendor_official", "uvx", "markitdown-mcp", "0.0.1a8", [], "microsoft/markitdown"),
    ("antv-chart", "community", "npx", "@antv/mcp-server-chart", "0.9.10", [], "antvis/mcp-server-chart"),
    ("browsermcp", "community", "npx", "@browsermcp/mcp", "2.4.0", [], "BrowserMCP/mcp"),
    ("mcp-atlassian", "community", "uvx", "mcp-atlassian", "0.23.1", [], "sooperset/mcp-atlassian"),
    ("excel", "community", "uvx", "excel-mcp-server", "2.2.6", ["stdio"], "haris-musa/excel-mcp-server"),
]


def docker_cmd(launcher: str, package: str, version: str, args: list[str]) -> list[str]:
    base = ["docker", "run", "--rm", "-i", "--memory", "1g", "--cpus", "2"]
    for k, v in DUMMY_ENV.items():
        base += ["-e", f"{k}={v}"]
    if launcher == "npx":
        return base + [NODE_IMAGE, "npx", "-y", f"{package}@{version}", *args]
    if launcher == "uvx":
        pin = [a for w in UVX_WITH.get(package, []) for a in ("--with", w)]
        return base + [UV_IMAGE, "uvx", *pin, f"{package}=={version}", *args]
    return base + [f"{package}:{version}", *args]


def _reader(stream, q: queue.Queue) -> None:
    for line in iter(stream.readline, b""):
        q.put(line)
    q.put(None)


def capture(launcher: str, package: str, version: str, args: list[str]) -> dict:
    proc = subprocess.Popen(docker_cmd(launcher, package, version, args), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out_q: queue.Queue = queue.Queue()
    err_lines: list[bytes] = []
    threading.Thread(target=_reader, args=(proc.stdout, out_q), daemon=True).start()
    threading.Thread(target=lambda: err_lines.extend(iter(proc.stderr.readline, b"")), daemon=True).start()
    deadline = time.monotonic() + TIMEOUT_S

    def send(msg: dict) -> None:
        proc.stdin.write((json.dumps(msg) + "\n").encode())
        proc.stdin.flush()

    def wait_for(req_id: int) -> dict:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"no response to id={req_id} within {TIMEOUT_S}s")
            try:
                line = out_q.get(timeout=left)
            except queue.Empty:
                continue
            if line is None:
                raise RuntimeError("server exited before responding")
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # log lines some servers print on stdout
            if isinstance(msg, dict) and msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"JSON-RPC error: {msg['error']}")
                return msg["result"]

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "trishul-rw2-capture", "version": "1.0"}}})
        init = wait_for(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, req = [], None, 2
        while True:
            send({"jsonrpc": "2.0", "id": req, "method": "tools/list",
                  "params": {"cursor": cursor} if cursor else {}})
            page = wait_for(req)
            tools += page.get("tools", [])
            cursor, req = page.get("nextCursor"), req + 1
            if not cursor:
                break
        return {"initialize": init, "tools": tools}
    except Exception as e:
        tail = b"".join(err_lines[-15:]).decode("utf-8", "replace")[-1500:]
        return {"error": f"{type(e).__name__}: {e}", "stderr_tail": tail}
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    log_path = OUT / "_capture_log.jsonl"
    for slug, tier, launcher, package, version, extra, repo in SERVERS:
        if args.only and slug not in args.only:
            continue
        t0 = time.monotonic()
        res = capture(launcher, package, version, extra)
        entry = {"slug": slug, "tier": tier, "launcher": launcher, "package": package,
                 "version": version, "args": extra, "repo": f"https://github.com/{repo}",
                 "captured_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                 "seconds": round(time.monotonic() - t0, 1)}
        if "error" in res or not res["tools"]:
            entry.update(status="failed", error=res.get("error", "tools/list returned 0 tools"),
                         stderr_tail=res.get("stderr_tail", ""))
            print(f"FAIL  {slug:30} {entry['error'][:110]}", flush=True)
        else:
            init = res["initialize"]
            manifest = {**{k: v for k, v in entry.items() if k != "seconds"},
                        "protocolVersion": init.get("protocolVersion"),
                        "serverInfo": init.get("serverInfo"),
                        "capabilities": init.get("capabilities"),
                        "tools": res["tools"]}
            (OUT / f"{slug}_v1.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                                                 encoding="utf-8")
            entry.update(status="ok", tools=len(res["tools"]))
            print(f"OK    {slug:30} {len(res['tools']):>3} tools  {entry['seconds']}s", flush=True)
        with log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
