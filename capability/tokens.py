"""Capability tokens: short-lived, single-use, scoped to one action on one resource.

A token is a JWT signed with Ed25519 (PyJWT, alg EdDSA; implementation.md §3.10). Claims:

    iss  "trishul"
    iat / nbf / exp   issued-at, not-before, expiry (ttl_seconds, default 30)
    jti  random nonce; a verifier accepts each jti once
    act  the action the bearer may perform, e.g. "tools/call"
    res  the single resource it may be performed on, e.g. the tool name
    inv  the invocation id the token was minted for

The backend mints one token per forwarded tool call, immediately before forwarding it.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

import jwt

from capability.keys import KeyPair, get_keypair

ISSUER = "trishul"
ALGORITHM = "EdDSA"
DEFAULT_TTL_SECONDS = 30
ACTION_CALL = "tools/call"


@dataclass(frozen=True)
class IssuedToken:
    token: str
    jti: str
    action: str
    resource: str
    invocation_id: str
    issued_at: float
    expires_at: float


def issue_token(action: str, resource: str, ttl_seconds: float = DEFAULT_TTL_SECONDS, *,
                invocation_id: str | None = None, keypair: KeyPair | None = None,
                now: float | None = None) -> IssuedToken:
    if not action or not resource:
        raise ValueError("a capability token needs a non-empty action and resource")
    if ttl_seconds <= 0:
        raise ValueError(f"ttl_seconds must be positive, got {ttl_seconds}")
    kp = keypair or get_keypair()
    iat = time.time() if now is None else now
    jti = secrets.token_urlsafe(16)
    inv = invocation_id or secrets.token_hex(6)
    claims = {"iss": ISSUER, "iat": iat, "nbf": iat, "exp": iat + ttl_seconds, "jti": jti,
              "act": action, "res": resource, "inv": inv}
    token = jwt.encode(claims, kp.private_key, algorithm=ALGORITHM, headers={"kid": kp.kid})
    return IssuedToken(token, jti, action, resource, inv, iat, iat + ttl_seconds)
