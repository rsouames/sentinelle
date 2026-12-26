"""Reading of a server certificate. No I/O."""

import warnings
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509

# The library has no common base class for the errors that a malformed certificate can cause.
_UNREADABLE = (
    ValueError,
    x509.DuplicateExtension,
    x509.InvalidVersion,
    x509.UnsupportedGeneralNameType,
)


@dataclass(frozen=True)
class Certificate:
    names: tuple[str, ...]
    not_before: datetime
    not_after: datetime

    def covers(self, host: str) -> bool:
        """Whether the certificate is made for a host. ``*`` stands for exactly one label."""
        parent = host.partition(".")[2]
        return any(
            parent == name[2:] if name.startswith("*.") else host == name for name in self.names
        )


def read_certificate(der: bytes) -> Certificate:
    """Read a certificate, or raise ``ValueError``."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # oddities of the server, not for our operator
            certificate = x509.load_der_x509_certificate(der)
            return Certificate(
                _names(certificate),
                certificate.not_valid_before_utc,
                certificate.not_valid_after_utc,
            )
    except _UNREADABLE as exc:
        raise ValueError(f"unreadable certificate: {exc}") from exc


def _names(certificate: x509.Certificate) -> tuple[str, ...]:
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return ()
    return tuple(name.lower() for name in extension.value.get_values_for_type(x509.DNSName))
