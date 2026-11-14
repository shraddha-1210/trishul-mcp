"""Capability Layer keys: one Ed25519 keypair per backend process, generated at startup.

The private key never leaves the process and is never written to disk. Tool servers verify
tokens with the public key, which the backend serves at GET /api/capability/public-key.
A backend restart therefore rotates the key and invalidates every outstanding token (they
live 30 s). `kid` is a short fingerprint of the public key, carried in the JWT header so a
verifier can tell a rotated key from a forged signature.
"""
from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


@dataclass(frozen=True)
class KeyPair:
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    kid: str

    @classmethod
    def generate(cls) -> "KeyPair":
        private = Ed25519PrivateKey.generate()
        public = private.public_key()
        return cls(private, public, key_id(public))

    @property
    def public_pem(self) -> str:
        return self.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def load_public_pem(pem: str) -> Ed25519PublicKey:
    """Parse a PEM public key. Raises ValueError if it is not an Ed25519 public key."""
    key = serialization.load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"expected an Ed25519 public key, got {type(key).__name__}")
    return key


_keypair: KeyPair | None = None
_lock = threading.Lock()


def get_keypair() -> KeyPair:
    """The process-wide keypair, generated on first use (the backend calls this at startup)."""
    global _keypair
    with _lock:
        if _keypair is None:
            _keypair = KeyPair.generate()
        return _keypair


def rotate() -> KeyPair:
    """Replace the process-wide keypair. Every token signed by the old key stops verifying."""
    global _keypair
    with _lock:
        _keypair = KeyPair.generate()
        return _keypair
