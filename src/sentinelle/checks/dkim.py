"""DKIM public key parsing (RFC 6376, RFC 8463). No I/O."""

import base64
import binascii
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key

from sentinelle.checks.tags import parse_tags


@dataclass(frozen=True)
class DkimKey:
    algorithm: str
    bits: int


def parse_dkim_key(text: str) -> DkimKey | None:
    """Return the key published in a DKIM record, or None if it is revoked or unreadable."""
    try:
        tags = parse_tags(text)
        raw = base64.b64decode("".join(tags.get("p", "").split()), validate=True)
        if not raw:
            return None
        if tags.get("k", "rsa").lower() == "ed25519":
            return DkimKey("ed25519", 256) if len(raw) == 32 else None
        key = load_der_public_key(raw)
    except (ValueError, binascii.Error, UnsupportedAlgorithm):
        return None
    return DkimKey("rsa", key.key_size) if isinstance(key, RSAPublicKey) else None
