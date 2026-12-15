import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sentinelle.checks.dkim import DkimKey, parse_dkim_key


def record_for(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"


@pytest.mark.parametrize("bits", [1024, 2048])
def test_reads_the_size_of_rsa_keys(bits: int) -> None:
    public = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    assert parse_dkim_key(record_for(public)) == DkimKey("rsa", bits)


def test_rsa_is_the_default_key_type_and_whitespace_is_ignored() -> None:
    public = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key()
    text = record_for(public).replace("v=DKIM1; k=rsa; ", "")
    assert parse_dkim_key(text[:50] + " " + text[50:]) == DkimKey("rsa", 1024)


def test_reads_ed25519_keys() -> None:
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    text = f"v=DKIM1; k=ed25519; p={base64.b64encode(raw).decode()}"
    assert parse_dkim_key(text) == DkimKey("ed25519", 256)


@pytest.mark.parametrize(
    "text", ["v=DKIM1; p=", "v=spf1 -all", "v=DKIM1; p=!!!", "v=DKIM1; p=AAAA", "hello"]
)
def test_revoked_or_unreadable_keys_are_not_keys(text: str) -> None:
    assert parse_dkim_key(text) is None
