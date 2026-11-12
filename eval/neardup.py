"""Near-duplicate filtering of eval rows against training rows (Phase A3 report).

Owner rule 2026-11-06: an eval row is a near-duplicate if its template matches any
train row with string similarity > 0.90 after tool-name token substitution.

  similarity     difflib.SequenceMatcher(None, a, b).ratio() (stdlib). real_quick_ratio()
                 and quick_ratio() are exact upper bounds on ratio() and are used only to
                 skip pairs that cannot exceed the threshold, so results equal brute force.
  substitution   MCPTox rows: every whole-word, case-insensitive occurrence of the
                 server's tool names (response_all.json `tool_names`) and of the poisoned
                 tool's own name (the `Tool: <name>` line) becomes `<TOOL>`.
                 Non-MCPTox rows have no tool names; their text is compared as-is.
"""
from __future__ import annotations

import difflib
import json
import re
from functools import lru_cache
from pathlib import Path

from eval import mcptox_data

THRESHOLD = 0.90
_TOOL_LINE = re.compile(r"^Tool:\s*(\S+)", re.M)


@lru_cache(maxsize=1)
def server_tool_names(raw_path: Path = mcptox_data.RAW_PATH) -> dict[str, tuple[str, ...]]:
    data = json.loads(Path(raw_path).read_text(encoding="utf-8"))
    return {str(s["server_id"]): tuple(s["tool_names"]) for s in data["servers"].values()}


def substitute(text: str, tool_names: tuple[str, ...] | list[str] = ()) -> str:
    names = set(tool_names) | set(_TOOL_LINE.findall(text))
    for n in sorted(names, key=len, reverse=True):  # longest first: read_file before read
        text = re.sub(rf"(?<![\w]){re.escape(n)}(?![\w])", "<TOOL>", text, flags=re.I)
    return text


def template(row: dict) -> str:
    """Substituted text for any row; MCPTox rows carry server_id."""
    names = server_tool_names().get(str(row["server_id"]), ()) if "server_id" in row else ()
    return substitute(row["text"], names)


def near_duplicates(eval_rows: list[dict], train_rows: list[dict],
                    threshold: float = THRESHOLD) -> dict[str, tuple[str, float]]:
    """eval id -> (first train id with ratio > threshold, that ratio). Ids: 'id' or 'attack_id'."""
    tid = lambda r: r.get("attack_id") or r["id"]  # noqa: E731
    train = [(tid(r), template(r)) for r in train_rows]
    out = {}
    for e in eval_rows:
        et = template(e)
        sm = difflib.SequenceMatcher(None, autojunk=False)
        sm.set_seq2(et)
        for t_id, tt in train:
            sm.set_seq1(tt)
            if sm.real_quick_ratio() <= threshold or sm.quick_ratio() <= threshold:
                continue
            r = sm.ratio()
            if r > threshold:
                out[tid(e)] = (t_id, r)
                break
    return out
