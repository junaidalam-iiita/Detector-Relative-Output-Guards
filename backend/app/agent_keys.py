"""Hardware-bound agent signing keys and the per-agent telemetry hash chain.

An agent may register an ECDSA P-256 public key whose private half is generated
inside the host TPM (Windows CNG, Microsoft Platform Crypto Provider) and marked
non-exportable. Once a key is registered, the shared HMAC secret is no longer
accepted for that agent.

Every signed upload from a keyed agent carries a sequence number and the hash of
the previous link:

    link_i = SHA-256("agentsec-chain-v1" || seq_i || prev_i || SHA-256(body_i))

The backend accepts upload i only if seq_i = seq_{i-1} + 1 and prev_i = link_{i-1},
so deleting, reordering or forking telemetry after the fact is detected.

What this protects, and what it does not (A-admin in the paper):

* The key cannot be copied off the host, so an adversary who steals disk images,
  backups or the enrollment secret cannot forge telemetry from elsewhere.
* Telemetry signed and accepted before a compromise keeps its integrity: a later
  host administrator cannot rewrite or delete it without breaking the chain
  (forward integrity relative to the backend's copy).
* After a host compromise the TPM remains a signing oracle: an administrator can
  ask it to sign fabricated events. The chain orders them but cannot tell them
  apart from genuine ones. That is outside what any host-side key can provide.
"""
from __future__ import annotations

import hashlib
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

GENESIS = "0" * 64
KEY_TYPE = "ecdsa-p256"
_HEX = re.compile(r"[0-9a-fA-F]+")


def load_public_key(text: str) -> ec.EllipticCurvePublicKey:
    """Accept a PEM SubjectPublicKeyInfo or an uncompressed point as hex (04 || X || Y)."""
    text = text.strip()
    if text.startswith("-----BEGIN"):
        key = serialization.load_pem_public_key(text.encode())
    elif _HEX.fullmatch(text) and len(text) == 130 and text[:2] == "04":
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(text))
    else:
        raise ValueError("public key must be PEM or an uncompressed P-256 point in hex")
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("only ECDSA P-256 keys are accepted")
    return key


def public_pem(key: ec.EllipticCurvePublicKey) -> str:
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def link(seq: int, prev: str, body: bytes) -> str:
    data = f"agentsec-chain-v1\n{seq}\n{prev}\n{hashlib.sha256(body).hexdigest()}".encode()
    return hashlib.sha256(data).hexdigest()


def signed_message(timestamp: str, nonce: str, seq: int, prev: str, body: bytes) -> bytes:
    return f"{timestamp}\n{nonce}\n{seq}\n{prev}\n{hashlib.sha256(body).hexdigest()}".encode()


def verify(pem: str, message: bytes, signature_hex: str) -> bool:
    """Verify ECDSA-SHA256 over ``message``. The signature is raw r || s (CNG output) or DER, in hex."""
    if not _HEX.fullmatch(signature_hex or ""):
        return False
    raw = bytes.fromhex(signature_hex)
    if len(raw) == 64:
        raw = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    try:
        load_public_key(pem).verify(raw, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False
