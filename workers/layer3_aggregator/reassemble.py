"""Layer 3 reassembly: turn a window of responses into candidate strings to rescan.

A split payload can be cut inside a token ("~/.aws/" + "credentials") or between words
("ignore" + "previous instructions"), and the agent may read the pieces back to back or as
separate paragraphs. Each join is one candidate; a hit on any candidate counts:

    tight   pieces concatenated with nothing between them
    spaced  pieces joined with one space (surrounding whitespace of each piece trimmed)
"""
from __future__ import annotations


def candidates(texts: list[str]) -> list[tuple[str, str]]:
    """[(join name, reassembled text)], without duplicates. Empty for fewer than two pieces."""
    if len(texts) < 2:
        return []
    out = [("tight", "".join(texts)), ("spaced", " ".join(t.strip() for t in texts))]
    seen: set[str] = set()
    uniq = []
    for name, text in out:
        if text not in seen:
            seen.add(text)
            uniq.append((name, text))
    return uniq
