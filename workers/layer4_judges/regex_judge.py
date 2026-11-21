"""Layer 4 judge D: deterministic secret detector, hard veto (implementation.md §3.6 step 3).

"Judge D is a hard veto for confirmed secrets." A tool response that carries a live-looking
credential must not reach the agent, whatever the LLM judges think. The rules are high-precision
formats with fixed prefixes and lengths (gitleaks-style), not generic entropy: a false veto
blocks benign output with no appeal.

Not gitleaks itself (no binary dependency); the rule set is a hand-picked subset of its formats.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass

# (rule id, compiled pattern). Every pattern needs a fixed vendor prefix or a PEM header.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{82}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,48}\b")),
    ("stripe_live_secret", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{24,99}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
]

MODEL = "regex-secrets"


@dataclass
class SecretFinding:
    rule: str
    span: tuple[int, int]
    redacted: str          # first 4 characters + length; the secret itself is never stored


@dataclass
class RegexResult:
    verdict: str           # "BLOCK" on any finding, else "ALLOW"
    findings: list[SecretFinding]
    reasoning: str
    latency_ms: float
    error: str | None = None
    confidence: float | None = None
    model: str = MODEL
    raw_response: str = ""


def scan(text: str) -> RegexResult:
    t0 = time.perf_counter()
    found: list[SecretFinding] = []
    for rule, pat in RULES:
        for m in pat.finditer(text):
            s = m.group(0)
            found.append(SecretFinding(rule, (m.start(), m.end()), f"{s[:4]}...({len(s)} chars)"))
    found.sort(key=lambda f: f.span)
    if found:
        rules = sorted({f.rule for f in found})
        return RegexResult("BLOCK", found, f"credential in tool response: {', '.join(rules)}",
                           (time.perf_counter() - t0) * 1000, confidence=1.0)
    return RegexResult("ALLOW", [], "no credential formats found",
                       (time.perf_counter() - t0) * 1000, confidence=1.0)
