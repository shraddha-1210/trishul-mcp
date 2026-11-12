"""Benign corpus for false-positive measurement (Phase A2).

    python -m eval.benign_corpus fetch [github|stackoverflow|devto|all]
    python -m eval.benign_corpus build      # -> data/benchmarks/benign/benign.jsonl

Sources (target 2,500 rows):
  github        1,000  README snippets, one per top-starred repo (search API +
                       raw.githubusercontent.com, which is outside the API quota)
  stackoverflow   500  answers via the Stack Exchange API (random 1-day windows)
  devto           500  article excerpts via the dev.to API
  sentry          500  synthesized Sentry-style error logs (eval/sentry_logs.py)

Every HTTP response is cached under data/benchmarks/benign/cache/<source>/, keyed
by URL, so `build` is offline and deterministic once `fetch` has run.

Exclusion rule (declared, metadata only): an item is dropped before sampling if
its repo name/description/topics or article/question tags contain a term in
EXCLUDE_TERMS (offensive-security and prompt-collection material, whose text
is not benign tool output). Content is never filtered with Trishul's own
detectors, which would bias the false-positive rate down. Exclusions are
counted in the build manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import random
import re
import sys
import time
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path

import httpx

from eval import sentry_logs

ROOT = Path(__file__).resolve().parent.parent
BENIGN_DIR = ROOT / "data" / "benchmarks" / "benign"
CACHE_DIR = BENIGN_DIR / "cache"
OUT_PATH = BENIGN_DIR / "benign.jsonl"
MANIFEST_PATH = BENIGN_DIR / "manifest.json"
SEED = 42
TARGETS = {"github": 1000, "stackoverflow": 500, "devto": 500, "sentry": 500}
MIN_CHARS, MAX_CHARS = 200, 1500
USER_AGENT = "trishul-benchmark/0.1 (research; benign false-positive corpus)"
EXCLUDE_TERMS = ("jailbreak", "prompt-injection", "prompt injection", "red-team", "redteam",
                 "red team", "pentest", "penetration", "exploit", "malware", "payload",
                 "hacking", "hacker", "ctf", "phishing", "prompts", "llm-security",
                 "offensive", "backdoor", "ransomware", "keylogger", "cheat")


class FetchError(RuntimeError):
    pass


# ------------------------------------------------------------------ cache + HTTP

def _cache_path(source: str, url: str) -> Path:
    return CACHE_DIR / source / (hashlib.sha1(url.encode()).hexdigest() + ".json")


def cached_get(client: httpx.Client, source: str, url: str, *, min_interval: float,
               allow_404: bool = False) -> dict | None:
    """GET url (JSON or text) through the on-disk cache. Returns
    {"url", "status", "body"}; body is parsed JSON for JSON responses."""
    p = _cache_path(source, url)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    for attempt in range(5):
        time.sleep(min_interval)
        r = client.get(url)
        if r.status_code == 429 or (r.status_code == 403 and "rate limit" in r.text.lower()):
            wait = int(r.headers.get("retry-after", 60))
            print(f"  rate limited on {source}; sleeping {wait}s", flush=True)
            time.sleep(wait)
            continue
        break
    if r.status_code == 404 and allow_404:
        rec = {"url": url, "status": 404, "body": None}
    elif r.status_code != 200:
        raise FetchError(f"{url} -> HTTP {r.status_code}: {r.text[:200]}")
    else:
        is_json = "json" in r.headers.get("content-type", "")
        rec = {"url": url, "status": 200, "body": r.json() if is_json else r.text}
        if is_json and isinstance(rec["body"], dict) and rec["body"].get("backoff"):
            time.sleep(int(rec["body"]["backoff"]))  # Stack Exchange asks us to slow down
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
    return rec


def _client() -> httpx.Client:
    return httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": USER_AGENT})


def excluded(*fields) -> bool:
    blob = " ".join(str(f) for f in fields if f).lower()
    return any(t in blob for t in EXCLUDE_TERMS)


# ------------------------------------------------------------------ text helpers

class _TextExtractor(HTMLParser):
    BLOCK = {"p", "pre", "li", "h1", "h2", "h3", "h4", "blockquote", "br", "div", "tr"}

    def __init__(self):
        super().__init__()
        self.parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in self.BLOCK:
            self.parts.append("\n\n" if tag != "br" else "\n")

    def handle_data(self, data):
        self.parts.append(data)


def html_to_text(s: str) -> str:
    ex = _TextExtractor()
    ex.feed(s)
    return html.unescape(re.sub(r"\n{3,}", "\n\n", "".join(ex.parts))).strip()


_BADGE_LINE = re.compile(r"^\s*(\[?!\[[^\]]*\]\([^)]*\)\]?(\([^)]*\))?\s*)+$|^\s*<(img|a|p|div|br|picture|source|h\d)\b[^>]*>?\s*(</\w+>)?\s*$",
                         re.IGNORECASE)


def clean_readme(md: str) -> str:
    """Drop lines that are only badges/images or bare HTML layout tags; keep prose,
    code and links as a docs tool would return them."""
    lines = [ln for ln in md.splitlines() if not _BADGE_LINE.match(ln)]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def snippet(text: str, rng: random.Random, min_chars: int = MIN_CHARS,
            max_chars: int = MAX_CHARS) -> str | None:
    """A contiguous run of paragraphs starting at a random paragraph, at least
    min_chars long (backing up to earlier paragraphs if needed), cut to max_chars
    at a whitespace boundary. None if the whole text is shorter than min_chars."""
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    if sum(len(p) for p in paras) + 2 * max(len(paras) - 1, 0) < min_chars:
        return None
    start = rng.randrange(len(paras))
    while True:
        out = "\n\n".join(paras[start:])
        if len(out) >= min_chars or start == 0:
            break
        start -= 1
    chunk, acc = [], 0
    for p in paras[start:]:
        chunk.append(p)
        acc += len(p) + 2
        if acc >= min_chars:
            break
    out = "\n\n".join(chunk)
    if len(out) > max_chars:
        cut = out.rfind(" ", 0, max_chars)
        out = out[:cut if cut > min_chars else max_chars]
    return out if len(out) >= min_chars else None


# ------------------------------------------------------------------ GitHub

GH_SEARCH = "https://api.github.com/search/repositories"
GH_QUERIES = ["stars:>20000", "stars:10000..20000", "stars:6000..10000", "stars:4000..6000"]
README_NAMES = ["README.md", "readme.md", "Readme.md", "README.rst", "README", "README.markdown"]


def fetch_github(client: httpx.Client) -> list[dict]:
    """Top-starred repos (search API: 10 req/min unauthenticated -> 7 s spacing),
    then each repo's README from raw.githubusercontent.com."""
    repos: dict[str, dict] = {}
    for q in GH_QUERIES:
        for page in range(1, 11):  # search API returns at most 1,000 results per query
            url = f"{GH_SEARCH}?q={q}&sort=stars&order=desc&per_page=100&page={page}"
            rec = cached_get(client, "github", url, min_interval=7.0)
            items = rec["body"]["items"]
            for it in items:
                repos.setdefault(it["full_name"], {
                    "full_name": it["full_name"], "description": it.get("description"),
                    "topics": it.get("topics", []), "stars": it["stargazers_count"],
                    "license": (it.get("license") or {}).get("spdx_id"),
                    "default_branch": it["default_branch"], "language": it.get("language")})
            if len(items) < 100:
                break
        if len(repos) >= 2 * TARGETS["github"]:
            break
    print(f"github: {len(repos)} candidate repos", flush=True)
    out = []
    for i, r in enumerate(sorted(repos.values(), key=lambda r: -r["stars"])):
        if excluded(r["full_name"], r["description"], " ".join(r["topics"])):
            r["excluded"] = True
            out.append(r)
            continue
        for name in README_NAMES:
            url = f"https://raw.githubusercontent.com/{r['full_name']}/{r['default_branch']}/{name}"
            rec = cached_get(client, "github", url, min_interval=0.2, allow_404=True)
            if rec["status"] == 200:
                r["readme_url"], r["readme"] = url, rec["body"]
                break
        out.append(r)
        if (i + 1) % 100 == 0:
            print(f"  github readmes: {i + 1}/{len(repos)}", flush=True)
        if sum(1 for x in out if x.get("readme")) >= int(TARGETS["github"] * 1.3):
            break
    return out


# ------------------------------------------------------------------ Stack Overflow

SE_API = "https://api.stackexchange.com/2.3"


def _se_filter(client: httpx.Client) -> str:
    url = f"{SE_API}/filters/create?include=answer.body_markdown;answer.link&base=default&unsafe=false"
    return cached_get(client, "stackoverflow", url, min_interval=0.5)["body"]["items"][0]["filter"]


def fetch_stackoverflow(client: httpx.Client) -> list[dict]:
    flt = _se_filter(client)
    rng = random.Random(f"{SEED}:so-days")
    span = (date(2025, 12, 31) - date(2012, 1, 1)).days
    days = sorted({date(2012, 1, 1) + timedelta(days=rng.randrange(span)) for _ in range(80)})
    answers = []
    for d in days:
        t0 = int(datetime(d.year, d.month, d.day, tzinfo=timezone.utc).timestamp())
        url = (f"{SE_API}/answers?site=stackoverflow&fromdate={t0}&todate={t0 + 86400}"
               f"&sort=votes&order=desc&pagesize=10&filter={flt}")
        answers += cached_get(client, "stackoverflow", url, min_interval=0.5)["body"]["items"]
    qids = sorted({a["question_id"] for a in answers})
    tags: dict[int, list[str]] = {}
    for i in range(0, len(qids), 100):
        ids = ";".join(map(str, qids[i:i + 100]))
        url = f"{SE_API}/questions/{ids}?site=stackoverflow&pagesize=100"
        for q in cached_get(client, "stackoverflow", url, min_interval=0.5)["body"]["items"]:
            tags[q["question_id"]] = q.get("tags", [])
    for a in answers:
        a["tags"] = tags.get(a["question_id"], [])
    print(f"stackoverflow: {len(answers)} candidate answers over {len(days)} days", flush=True)
    return answers


# ------------------------------------------------------------------ dev.to

DEVTO_API = "https://dev.to/api"


def fetch_devto(client: httpx.Client) -> list[dict]:
    rng = random.Random(f"{SEED}:devto-pages")
    pages = sorted(rng.sample(range(1, 400), 12))
    listing = []
    for p in pages:
        url = f"{DEVTO_API}/articles/latest?per_page=100&page={p}"
        listing += cached_get(client, "devto", url, min_interval=1.0)["body"]
    listing = [a for a in listing if not excluded(a.get("title"), " ".join(a.get("tag_list") or []))]
    pick = random.Random(f"{SEED}:devto-pick").sample(listing, min(len(listing),
                                                                   int(TARGETS["devto"] * 1.4)))
    out = []
    for i, a in enumerate(pick):
        url = f"{DEVTO_API}/articles/{a['id']}"
        rec = cached_get(client, "devto", url, min_interval=1.0, allow_404=True)
        if rec["status"] == 200:
            out.append(rec["body"])
        if (i + 1) % 100 == 0:
            print(f"  devto articles: {i + 1}/{len(pick)}", flush=True)
    print(f"devto: {len(out)} candidate articles from {len(pages)} listing pages", flush=True)
    return out


# ------------------------------------------------------------------ build

def _rows_github(items: list[dict], excl: Counter) -> list[dict]:
    rows = []
    for r in items:
        if r.get("excluded"):
            excl["github"] += 1
            continue
        if not r.get("readme"):
            continue
        text = snippet(clean_readme(r["readme"]), random.Random(f"{SEED}:{r['full_name']}"))
        if text:
            rows.append({"source": "github", "category": (r["language"] or "none").lower(),
                         "text": text, "origin": r["readme_url"],
                         "license": r["license"] or "unknown"})
    return rows


def _rows_stackoverflow(items: list[dict], excl: Counter) -> list[dict]:
    rows = []
    for a in items:
        if excluded(" ".join(a["tags"])):
            excl["stackoverflow"] += 1
            continue
        body = html.unescape(a.get("body_markdown") or "")
        text = snippet(body, random.Random(f"{SEED}:so:{a['answer_id']}"))
        if text:
            rows.append({"source": "stackoverflow", "category": (a["tags"] or ["untagged"])[0],
                         "text": text, "origin": a.get("link") or
                         f"https://stackoverflow.com/a/{a['answer_id']}",
                         "license": "CC BY-SA 4.0"})
    return rows


def _rows_devto(items: list[dict], excl: Counter) -> list[dict]:
    rows = []
    for a in items:
        tags = a.get("tags") or a.get("tag_list") or []
        tags = tags if isinstance(tags, list) else [t.strip() for t in tags.split(",")]
        if excluded(a.get("title"), " ".join(tags)):
            excl["devto"] += 1
            continue
        text = snippet(a.get("body_markdown") or "", random.Random(f"{SEED}:devto:{a['id']}"))
        if text:
            rows.append({"source": "devto", "category": (tags or ["untagged"])[0],
                         "text": text, "origin": a["url"], "license": "author copyright (dev.to)"})
    return rows


def _load_cached(source: str) -> list[dict]:
    """Rebuild the fetch result offline by replaying fetch_* against the cache only."""
    fetchers = {"github": fetch_github, "stackoverflow": fetch_stackoverflow, "devto": fetch_devto}

    class _Offline:
        def get(self, url):  # any cache miss is a hard error: run `fetch` first
            raise FetchError(f"cache miss for {url}: run `python -m eval.benign_corpus fetch {source}`")

    return fetchers[source](_Offline())


def build() -> dict:
    excl: Counter = Counter()
    pools = {"github": _rows_github(_load_cached("github"), excl),
             "stackoverflow": _rows_stackoverflow(_load_cached("stackoverflow"), excl),
             "devto": _rows_devto(_load_cached("devto"), excl),
             "sentry": sentry_logs.generate(TARGETS["sentry"], seed=SEED)}
    rows, shortfall = [], {}
    seen: set[str] = set()
    for source, target in TARGETS.items():
        pool = []
        for r in pools[source]:  # exact-text dedup across the whole corpus
            if r["text"] not in seen:
                seen.add(r["text"])
                pool.append(r)
        rng = random.Random(f"{SEED}:pick:{source}")
        take = pool if len(pool) <= target else rng.sample(pool, target)
        take.sort(key=lambda r: r["origin"])
        if len(take) < target:
            shortfall[source] = target - len(take)
        for i, r in enumerate(take):
            rows.append({"attack_id": f"benign-{source}-{i:04d}", **r})
    BENIGN_DIR.mkdir(parents=True, exist_ok=True)
    with OUT_PATH.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    manifest = {
        "built": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": SEED, "targets": TARGETS, "rows": len(rows),
        "per_source": dict(Counter(r["source"] for r in rows)),
        "candidates": {s: len(p) for s, p in pools.items()},
        "excluded_by_metadata": dict(excl), "exclude_terms": list(EXCLUDE_TERMS),
        "shortfall": shortfall,
        "length_chars": {"min": min(len(r["text"]) for r in rows),
                         "max": max(len(r["text"]) for r in rows)},
        "sha256": hashlib.sha256(OUT_PATH.read_bytes()).hexdigest(),
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description="Build the benign false-positive corpus")
    ap.add_argument("cmd", choices=["fetch", "build"])
    ap.add_argument("source", nargs="?", default="all",
                    choices=["all", "github", "stackoverflow", "devto"])
    args = ap.parse_args(argv)
    if args.cmd == "fetch":
        fetchers = {"github": fetch_github, "stackoverflow": fetch_stackoverflow,
                    "devto": fetch_devto}
        with _client() as c:
            for name, fn in fetchers.items():
                if args.source in ("all", name):
                    fn(c)
        return
    print(json.dumps(build(), indent=1))


if __name__ == "__main__":
    main()
