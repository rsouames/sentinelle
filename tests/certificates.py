"""Certificates made on the fly, for the TLS tests."""

import ssl
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DAY = timedelta(days=1)


class Authority:
    """A certificate authority, or the issuer of a self-signed certificate."""

    def __init__(self, name: str, parent: "Authority | None" = None, days: int = 900) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.certificate = _sign(self.name, self.key, parent or self, -900, days, None)


class Leaf:
    """A server certificate, valid from ``start`` to ``end`` days from now."""

    def __init__(
        self,
        issuer: Authority | None = None,
        *,
        names: Sequence[str] = ("a.ch",),
        start: float = -30,
        end: float = 60,
        common_name: str = "leaf",
    ) -> None:
        own = Authority(common_name)
        self.key = own.key
        self.issuer = issuer
        self.certificate = _sign(own.name, own.key, issuer or own, start, end, names)

    @property
    def der(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.DER)

    def server_context(self, folder: Path, *, send_issuer: bool = True) -> ssl.SSLContext:
        chain = [self.certificate]
        if self.issuer is not None and send_issuer:
            chain.append(self.issuer.certificate)
        file = folder / "server.pem"
        file.write_bytes(
            self.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            + b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(file)
        return context


def _sign(
    name: x509.Name,
    key: ec.EllipticCurvePrivateKey,
    issuer: Authority,
    start: float,
    end: float,
    names: Sequence[str] | None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + start * DAY)
        .not_valid_after(now + end * DAY)
        .add_extension(x509.BasicConstraints(ca=names is None, path_length=None), critical=True)
    )
    if names:
        san = x509.SubjectAlternativeName([x509.DNSName(value) for value in names])
        builder = builder.add_extension(san, critical=False)
    return builder.sign(issuer.key, hashes.SHA256())
