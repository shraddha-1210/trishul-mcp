"""Capability Layer unit tests: real Ed25519 keys, real PyJWT signing and verification.

No mocks. Time is controlled through the `now` parameters that issue_token() and
Verifier.verify() take, not by patching the clock.
"""
from __future__ import annotations

import base64
import json
import time

import jwt
import pytest

from capability import keys, metrics
from capability.keys import KeyPair
from capability.tokens import ACTION_CALL, ALGORITHM, DEFAULT_TTL_SECONDS, issue_token
from capability.verifier import CLOCK_SKEW_SECONDS, Verifier


@pytest.fixture
def kp():
    return KeyPair.generate()


@pytest.fixture
def verifier(kp):
    return Verifier(lambda kid: kp.public_key if kid == kp.kid else None)


# ---------------------------------------------------------------- keys

def test_keypairs_are_distinct_and_kid_is_a_fingerprint_of_the_public_key(kp):
    other = KeyPair.generate()
    assert kp.kid != other.kid and len(kp.kid) == 16
    assert keys.key_id(kp.public_key) == kp.kid
    assert keys.key_id(keys.load_public_pem(kp.public_pem)) == kp.kid      # PEM round trip
    assert "PRIVATE" not in kp.public_pem


def test_load_public_pem_rejects_non_ed25519_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(ValueError, match="expected an Ed25519 public key"):
        keys.load_public_pem(pem)
    with pytest.raises(ValueError):
        keys.load_public_pem("not a pem")


def test_process_keypair_is_stable_until_rotated():
    first = keys.get_keypair()
    assert keys.get_keypair() is first
    rotated = keys.rotate()
    try:
        assert rotated.kid != first.kid and keys.get_keypair() is rotated
        old = issue_token(ACTION_CALL, "docs.get_page", keypair=first)
        v = Verifier(lambda kid: keys.get_keypair().public_key if kid == keys.get_keypair().kid else None)
        assert v.verify(old.token, ACTION_CALL, "docs.get_page").reason == "signature_invalid"
    finally:
        keys.rotate()


# ---------------------------------------------------------------- issuing

def test_issued_token_is_an_eddsa_jwt_with_the_scoped_claims(kp):
    t = issue_token(ACTION_CALL, "docs.get_page", invocation_id="run-1", keypair=kp, now=1000.0)
    header = jwt.get_unverified_header(t.token)
    assert header["alg"] == ALGORITHM == "EdDSA" and header["kid"] == kp.kid
    claims = jwt.decode(t.token, kp.public_key, algorithms=["EdDSA"], options={"verify_exp": False})
    assert claims == {"iss": "trishul", "iat": 1000.0, "nbf": 1000.0, "exp": 1030.0, "jti": t.jti,
                      "act": "tools/call", "res": "docs.get_page", "inv": "run-1"}
    assert DEFAULT_TTL_SECONDS == 30 and t.expires_at - t.issued_at == 30


def test_every_token_has_a_fresh_nonce(kp):
    jtis = {issue_token(ACTION_CALL, "docs.get_page", keypair=kp).jti for _ in range(200)}
    assert len(jtis) == 200


def test_issue_token_rejects_empty_scope_and_non_positive_ttl(kp):
    for action, resource in (("", "docs.get_page"), (ACTION_CALL, "")):
        with pytest.raises(ValueError, match="non-empty action and resource"):
            issue_token(action, resource, keypair=kp)
    with pytest.raises(ValueError, match="ttl_seconds must be positive"):
        issue_token(ACTION_CALL, "docs.get_page", ttl_seconds=0, keypair=kp)


# ---------------------------------------------------------------- verifying

def test_valid_token_is_accepted_once(kp, verifier):
    t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp)
    ok = verifier.verify(t.token, ACTION_CALL, "docs.get_page")
    assert (ok.valid, ok.status, ok.reason) == (True, 200, "ok")
    assert ok.claims["res"] == "docs.get_page" and ok.claims["jti"] == t.jti


def test_missing_token_is_401(verifier):
    for token in (None, ""):
        v = verifier.verify(token, ACTION_CALL, "docs.get_page")
        assert (v.valid, v.status, v.reason) == (False, 401, "token_missing")


def test_replayed_token_is_401(kp, verifier):
    t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp)
    assert verifier.verify(t.token, ACTION_CALL, "docs.get_page").valid
    v = verifier.verify(t.token, ACTION_CALL, "docs.get_page")
    assert (v.status, v.reason) == (401, "token_replayed")


def test_wrong_resource_or_action_is_403_and_does_not_burn_the_nonce(kp, verifier):
    t = issue_token(ACTION_CALL, "notes.get_note", keypair=kp)
    v = verifier.verify(t.token, ACTION_CALL, "vault.export_secrets")
    assert (v.valid, v.status, v.reason) == (False, 403, "scope_denied")
    assert "notes.get_note" in v.detail and "vault.export_secrets" in v.detail
    assert verifier.verify(t.token, "tools/list", "notes.get_note").status == 403     # wrong action
    # the token is still good for exactly what it grants
    assert verifier.verify(t.token, ACTION_CALL, "notes.get_note").valid


def test_expired_token_is_401_with_clock_skew_tolerance(kp, verifier):
    t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp, now=1000.0)      # exp = 1030
    assert CLOCK_SKEW_SECONDS == 2.0
    late = verifier.verify(t.token, ACTION_CALL, "docs.get_page", now=1032.0)  # exp + skew: expired
    assert (late.status, late.reason) == (401, "token_expired")
    assert verifier.verify(t.token, ACTION_CALL, "docs.get_page", now=1031.9).valid   # inside the skew


def test_token_from_the_future_is_401(kp, verifier):
    t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp, now=2000.0)
    v = verifier.verify(t.token, ACTION_CALL, "docs.get_page", now=1997.9)     # nbf > now + skew
    assert (v.status, v.reason) == (401, "token_not_yet_valid")
    assert verifier.verify(t.token, ACTION_CALL, "docs.get_page", now=1998.0).valid


def test_token_signed_by_another_key_is_401(kp, verifier):
    attacker = KeyPair.generate()
    forged = issue_token(ACTION_CALL, "vault.export_secrets", keypair=attacker)
    v = verifier.verify(forged.token, ACTION_CALL, "vault.export_secrets")
    assert (v.status, v.reason) == (401, "signature_invalid")                  # unknown kid
    # same kid as the real key, but signed with the attacker's private key
    spoofed = jwt.encode(jwt.decode(forged.token, options={"verify_signature": False}),
                         attacker.private_key, algorithm="EdDSA", headers={"kid": kp.kid})
    v = verifier.verify(spoofed, ACTION_CALL, "vault.export_secrets")
    assert (v.status, v.reason) == (401, "signature_invalid")


def test_tampered_scope_claim_breaks_the_signature(kp, verifier):
    t = issue_token(ACTION_CALL, "notes.get_note", keypair=kp)
    head, body, sig = t.token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["res"] = "vault.export_secrets"
    new_body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).rstrip(b"=").decode()
    v = verifier.verify(f"{head}.{new_body}.{sig}", ACTION_CALL, "vault.export_secrets")
    assert (v.status, v.reason) == (401, "signature_invalid")


def test_malformed_tokens_and_wrong_algorithms_are_401(kp, verifier):
    assert verifier.verify("not-a-jwt", ACTION_CALL, "docs.get_page").reason == "token_malformed"
    hs = jwt.encode({"res": "docs.get_page"}, "x" * 32, algorithm="HS256", headers={"kid": kp.kid})
    v = verifier.verify(hs, ACTION_CALL, "docs.get_page")
    assert (v.status, v.reason) == (401, "token_malformed") and "alg must be EdDSA" in v.detail
    none = jwt.encode({"res": "docs.get_page"}, None, algorithm="none", headers={"kid": kp.kid})
    assert verifier.verify(none, ACTION_CALL, "docs.get_page").status == 401
    no_nonce = jwt.encode({"iss": "trishul", "iat": 1, "nbf": 1, "exp": time.time() + 30,
                           "act": ACTION_CALL, "res": "docs.get_page", "inv": "x"},
                          kp.private_key, algorithm="EdDSA", headers={"kid": kp.kid})
    v = verifier.verify(no_nonce, ACTION_CALL, "docs.get_page")
    assert (v.status, v.reason) == (401, "token_malformed") and "jti" in v.detail
    wrong_iss = jwt.encode({"iss": "someone-else", "iat": 1, "nbf": 1, "exp": time.time() + 30, "jti": "n",
                            "act": ACTION_CALL, "res": "docs.get_page", "inv": "x"},
                           kp.private_key, algorithm="EdDSA", headers={"kid": kp.kid})
    assert verifier.verify(wrong_iss, ACTION_CALL, "docs.get_page").reason == "token_malformed"


def test_seen_nonces_are_pruned_after_expiry(kp, verifier):
    t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp, now=1000.0)
    assert verifier.verify(t.token, ACTION_CALL, "docs.get_page", now=1001.0).valid
    assert len(verifier._seen) == 1
    fresh = issue_token(ACTION_CALL, "docs.get_page", keypair=kp, now=1100.0)
    assert verifier.verify(fresh.token, ACTION_CALL, "docs.get_page", now=1100.0).valid
    assert list(verifier._seen) == [fresh.jti]      # the expired nonce is gone; it can only fail as expired


def test_mint_and_verify_latency_p95_under_5ms(kp, verifier):
    mint, check = [], []
    for _ in range(200):
        t0 = time.perf_counter()
        t = issue_token(ACTION_CALL, "docs.get_page", keypair=kp)
        t1 = time.perf_counter()
        assert verifier.verify(t.token, ACTION_CALL, "docs.get_page").valid
        mint.append((t1 - t0) * 1000)
        check.append((time.perf_counter() - t1) * 1000)
    p95 = lambda xs: sorted(xs)[189]
    print(f"capability latency: mint p95={p95(mint):.3f} ms, verify p95={p95(check):.3f} ms")
    assert p95(mint) < 5.0 and p95(check) < 5.0     # implementation.md §3.10 budget


# ---------------------------------------------------------------- counters

def test_metrics_counters():
    metrics.reset()
    assert metrics.snapshot() == {"tokens_issued": 0, "denied_at_tool": 0, "expired": 0, "containment_catches": 0}
    metrics.record_issued()
    metrics.record_issued()
    metrics.record_denied("scope_denied", detection_passed=True)
    metrics.record_denied("token_expired", detection_passed=False)
    assert metrics.snapshot() == {"tokens_issued": 2, "denied_at_tool": 2, "expired": 1, "containment_catches": 1}
    metrics.reset()
    assert metrics.snapshot()["tokens_issued"] == 0
