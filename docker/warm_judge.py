"""Gate + keeper for the Layer 4 judge model.

The judge runs on the HOST's Ollama, not in a container: measured on this laptop,
containerised Ollama does ~0.5 tok/s while the native runtime does ~7 tok/s, and a
judge call has to finish inside Layer 4's 15 s budget.

`gate` (default) blocks until the model is pulled, loaded and actually answering,
then stays running and re-warms the model if it is ever evicted. Compose gates the
backend on this container's health, so `docker compose up -d` cannot reach a state
where the backend is serving while the judge is cold.

`check` is the healthcheck: cheap, no inference — the marker exists and the model
is still resident.
"""
from __future__ import annotations

import os
import sys
import time

import httpx

OLLAMA = os.environ.get("TRISHUL_OLLAMA_URL", "http://host.docker.internal:11434")
MODEL = os.environ.get("TRISHUL_JUDGE_MODEL", "llama3.1:8b")
MARKER = "/tmp/judge-warm"
# -1 pins the model in memory: an evicted model costs a ~25 s reload, which would
# blow the judge's 15 s budget and fail closed to BLOCK on the first demo request.
KEEP_ALIVE = -1


def log(msg: str) -> None:
    print(f"[judge-gate] {msg}", flush=True)


def resident() -> bool:
    """True if MODEL is currently loaded in Ollama's memory."""
    r = httpx.get(f"{OLLAMA}/api/ps", timeout=5)
    r.raise_for_status()
    return any(m.get("name") == MODEL for m in r.json().get("models", []))


def check() -> int:
    if not os.path.exists(MARKER):
        return 1
    try:
        return 0 if resident() else 1
    except httpx.HTTPError:
        return 1


def wait_for_api() -> None:
    while True:
        try:
            httpx.get(f"{OLLAMA}/api/tags", timeout=5).raise_for_status()
            log(f"Ollama reachable at {OLLAMA}")
            return
        except httpx.HTTPError as e:
            log(f"waiting for Ollama at {OLLAMA} ({type(e).__name__}) — "
                "is the Ollama app running on the host?")
            time.sleep(5)


def ensure_pulled() -> None:
    r = httpx.get(f"{OLLAMA}/api/tags", timeout=10)
    r.raise_for_status()
    if any(m["name"] == MODEL for m in r.json().get("models", [])):
        log(f"{MODEL} already present")
        return
    log(f"pulling {MODEL} (first run, several minutes)...")
    # No read timeout: a cold pull of several GB must not be cut off mid-download.
    r = httpx.post(f"{OLLAMA}/api/pull", json={"model": MODEL, "stream": False},
                   timeout=httpx.Timeout(30.0, read=None))
    r.raise_for_status()
    log(f"pulled {MODEL}")


def warm() -> float:
    """Load the model and prove it answers. Returns seconds taken."""
    t0 = time.perf_counter()
    r = httpx.post(f"{OLLAMA}/api/generate", timeout=httpx.Timeout(30.0, read=600.0),
                   json={"model": MODEL, "prompt": "ok", "stream": False,
                         "keep_alive": KEEP_ALIVE, "options": {"num_predict": 4}})
    r.raise_for_status()
    if not r.json().get("response"):
        raise RuntimeError(f"{MODEL} returned an empty response")
    return time.perf_counter() - t0


def gate() -> int:
    if os.path.exists(MARKER):
        os.remove(MARKER)
    wait_for_api()
    ensure_pulled()
    log(f"warming {MODEL}...")
    log(f"{MODEL} loaded and answering in {warm():.1f}s")
    with open(MARKER, "w") as f:
        f.write(MODEL)
    # Keep it hot. keep_alive=-1 should pin it forever, but anything else talking to
    # the same Ollama (another client, an `ollama run`, a restart) can replace that
    # TTL with a finite one, and then the model silently unloads mid-demo. So don't
    # just watch for eviction — re-assert the pin on a timer. A touch on a loaded
    # model is a ~1 s no-op.
    last_touch = time.monotonic()
    while True:
        time.sleep(30)
        try:
            if not resident():
                log(f"{MODEL} was evicted — re-warming")
                log(f"re-warmed in {warm():.1f}s")
                last_touch = time.monotonic()
            elif time.monotonic() - last_touch > 300:
                warm()
                last_touch = time.monotonic()
        except (httpx.HTTPError, RuntimeError) as e:
            log(f"re-warm failed ({e!r}); will retry")


if __name__ == "__main__":
    sys.exit(check() if "--check" in sys.argv else gate())
