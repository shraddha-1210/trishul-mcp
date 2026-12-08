"""Capability token verification, as run by a tool server on every tools/call.

Checks, in order; the first failure decides the answer:

    1. token present                          else 401 token_missing
    2. well-formed JWT, alg EdDSA, known kid  else 401 token_malformed / signature_invalid
    3. Ed25519 signature                      else 401 signature_invalid
    4. all claims present, iss == "trishul"   else 401 token_malformed
    5. nbf <= now + skew                      else 401 token_not_yet_valid
    6. now < exp + skew                       else 401 token_expired
    7. act == action and res == resource      else 403 scope_denied
    8. jti not seen before                    else 401 token_replayed

401 = the bearer has not proven it holds a valid token. 403 = a genuine, live token that
does not grant this action on this resource. A token is consumed (its nonce recorded) only
when every check passes, so a wrong-scope attempt does not burn the nonce.

implementation.md §3.10 folds "signature invalid" into reason "scope_denied"; they are kept
apart here because the two map to different HTTP statuses.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from capability.tokens import ALGORITHM, ISSUER

CLOCK_SKEW_SECONDS = 2.0
REQUIRED_CLAIMS = ("iss", "iat", "nbf", "exp", "jti", "act", "res", "inv")

# kid -> public key, or None when the verifier does not know that key
KeyLookup = Callable[[str], Ed25519PublicKey | None]


@dataclass(frozen=True)
class Verification:
    valid: bool
    status: int            # 200, 401 or 403
    reason: str            # "ok" or the failure reason
    detail: str = ""
    claims: dict | None = None


def _deny(status: int, reason: str, detail: str = "", claims: dict | None = None) -> Verification:
    return Verification(False, status, reason, detail, claims)


class Verifier:
    def __init__(self, key_lookup: KeyLookup, clock_skew_seconds: float = CLOCK_SKEW_SECONDS):
        self._key_lookup = key_lookup
        self._skew = clock_skew_seconds
        self._seen: dict[str, float] = {}       # jti -> exp, pruned after expiry
        self._lock = threading.Lock()

    def verify(self, token: str | None, action: str, resource: str, *,
               now: float | None = None, consume: bool = True) -> Verification:
        """consume=False runs every check except recording the nonce, for an enforcement point
        (the Layer 0 reference monitor) that must not burn a token the tool server will verify."""
        now = time.time() if now is None else now
        if not token:
            return _deny(401, "token_missing", "no capability token presented")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            return _deny(401, "token_malformed", f"not a JWT: {e}")
        if header.get("alg") != ALGORITHM:
            return _deny(401, "token_malformed", f"alg must be {ALGORITHM}, got {header.get('alg')!r}")
        kid = header.get("kid")
        key = self._key_lookup(kid) if isinstance(kid, str) else None
        if key is None:
            return _deny(401, "signature_invalid", f"token signed by unknown key {kid!r}")
        try:
            # Time claims are checked below against `now` and the skew, so PyJWT's own
            # clock checks are off; the signature and algorithm checks are on.
            claims = jwt.decode(token, key, algorithms=[ALGORITHM],
                                options={"verify_exp": False, "verify_nbf": False,
                                         "verify_iat": False, "verify_aud": False})
        except jwt.InvalidSignatureError:
            return _deny(401, "signature_invalid", "Ed25519 signature does not verify")
        except jwt.PyJWTError as e:
            return _deny(401, "token_malformed", str(e))
        missing = [c for c in REQUIRED_CLAIMS if c not in claims]
        if missing:
            return _deny(401, "token_malformed", f"missing claim(s): {', '.join(missing)}")
        if claims["iss"] != ISSUER:
            return _deny(401, "token_malformed", f"unexpected issuer {claims['iss']!r}")
        if not all(isinstance(claims[c], (int, float)) for c in ("iat", "nbf", "exp")):
            return _deny(401, "token_malformed", "iat / nbf / exp must be numbers")
        if claims["nbf"] > now + self._skew:
            return _deny(401, "token_not_yet_valid", f"not valid for another {claims['nbf'] - now:.1f}s", claims)
        if now >= claims["exp"] + self._skew:
            return _deny(401, "token_expired", f"expired {now - claims['exp']:.1f}s ago", claims)
        if claims["act"] != action or claims["res"] != resource:
            return _deny(403, "scope_denied",
                         f"token grants {claims['act']} on {claims['res']!r}, "
                         f"not {action} on {resource!r}", claims)
        with self._lock:
            for jti in [j for j, exp in self._seen.items() if now >= exp + self._skew]:
                del self._seen[jti]
            if claims["jti"] in self._seen:
                return _deny(401, "token_replayed", "this token has already been used", claims)
            if consume:
                self._seen[claims["jti"]] = claims["exp"]
        return Verification(True, 200, "ok", claims=claims)
