"""Signature profiles for TrustChain. All primitives are provided by cryptography.

Key and signature encodings are fixed-width. The hybrid is an application
profile requiring both signatures over the same domain-separated transcript.
Only Ed25519 has a legacy representation without a signed algorithm name.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519

ED = "ed25519"
ML = "ml-dsa-65"
HYBRID = "ed25519+ml-dsa-65"
PUBLIC_BYTES = {ED: 32, ML: 1952, HYBRID: 1984}
SIGNATURE_BYTES = {ED: 64, ML: 3309, HYBRID: 3373}
SEED_BYTES = {ED: 32, ML: 32, HYBRID: 64}
HYBRID_DOMAIN = b"TrustChain-Hybrid-Ed25519-ML-DSA-65-v1\x00"


def algorithm(value: str) -> str:
    """Normalize external names. Signed identifiers are always lowercase."""
    if not isinstance(value, str) or value.lower() not in PUBLIC_BYTES:
        raise ValueError(f"Unsupported algorithm: {value!r}")
    return value.lower()


def display_name(value: str) -> str:
    return {ED: "Ed25519", ML: "ML-DSA-65", HYBRID: "Ed25519+ML-DSA-65"}[
        algorithm(value)
    ]


def public_algorithm(raw: bytes) -> str:
    """Resolve the suite from a trusted public key, never from the message."""
    for name, length in PUBLIC_BYTES.items():
        if len(raw) == length:
            return name
    raise ValueError("Invalid public key length")


def _ml():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as exc:
        raise RuntimeError(
            "ML-DSA-65 requires trustchain[pq] and a compatible OpenSSL"
        ) from exc
    return mldsa


@dataclass(frozen=True)
class HybridPublicKey:
    classical: ed25519.Ed25519PublicKey
    pq: Any

    def public_bytes_raw(self) -> bytes:
        return self.classical.public_bytes_raw() + self.pq.public_bytes_raw()

    def transcript(self, data: bytes) -> bytes:
        return HYBRID_DOMAIN + self.public_bytes_raw() + data

    def verify(self, signature: bytes, data: bytes) -> None:
        if len(signature) != SIGNATURE_BYTES[HYBRID]:
            raise ValueError("Invalid hybrid signature length")
        msg = self.transcript(data)
        self.classical.verify(signature[:64], msg)
        self.pq.verify(signature[64:], msg)


@dataclass(frozen=True)
class HybridPrivateKey:
    classical: ed25519.Ed25519PrivateKey = field(repr=False)
    pq: Any = field(repr=False)

    def private_bytes_raw(self) -> bytes:
        return self.classical.private_bytes_raw() + self.pq.private_bytes_raw()

    def public_key(self) -> HybridPublicKey:
        return HybridPublicKey(self.classical.public_key(), self.pq.public_key())

    def sign(self, data: bytes) -> bytes:
        msg = self.public_key().transcript(data)
        return self.classical.sign(msg) + self.pq.sign(msg)


def generate(name: str) -> Any:
    name = algorithm(name)
    if name == ED:
        return ed25519.Ed25519PrivateKey.generate()
    pq = _ml().MLDSA65PrivateKey.generate()
    if name == ML:
        return pq
    return HybridPrivateKey(ed25519.Ed25519PrivateKey.generate(), pq)


def from_seed(name: str, raw: bytes) -> Any:
    name = algorithm(name)
    if len(raw) != SEED_BYTES[name]:
        raise ValueError(f"Invalid {name} seed length")
    if name == ED:
        return ed25519.Ed25519PrivateKey.from_private_bytes(raw)
    pq = _ml().MLDSA65PrivateKey.from_seed_bytes(raw[-32:])
    if name == ML:
        return pq
    return HybridPrivateKey(ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32]), pq)


def public_key(raw: bytes, *, expected: str | None = None) -> Any:
    name = public_algorithm(raw)
    if expected is not None and algorithm(expected) != name:
        raise ValueError("Public key does not match configured algorithm")
    if name == ED:
        return ed25519.Ed25519PublicKey.from_public_bytes(raw)
    pq = _ml().MLDSA65PublicKey.from_public_bytes(raw[-1952:])
    if name == ML:
        return pq
    return HybridPublicKey(ed25519.Ed25519PublicKey.from_public_bytes(raw[:32]), pq)


def signature_versions(name: str, alg: str | None, sid: str | None) -> tuple[bool, ...]:
    """First check the authenticated profile, then allow legacy Ed25519 only."""
    if alg is None and name == ED:
        return (True, False)
    if alg != name or not isinstance(sid, str) or not sid:
        raise ValueError(
            "Signed algorithm or signature_id does not match the key profile"
        )
    return (True,)
