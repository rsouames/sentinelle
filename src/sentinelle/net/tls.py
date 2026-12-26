"""One TLS handshake with a website: its certificate and the version it chooses. No request."""

import ssl
from dataclasses import dataclass
from typing import Protocol, cast

import httpcore
import httpx

from sentinelle.net import guarded

_PORT = 443
_TIMEOUT_SECONDS = 10.0


class TlsError(Exception):
    """No handshake was possible. Says nothing about the quality of the site."""


@dataclass(frozen=True)
class TlsFailure:
    """Why the certificate was refused. OpenSSL only gives the first reason that it meets."""

    code: int  # X509_V_ERR_...
    reason: str


@dataclass(frozen=True)
class TlsObservation:
    version: str  # as named by the ssl module, e.g. "TLSv1.2"
    certificate: bytes  # DER
    failure: TlsFailure | None


class TlsProber(Protocol):
    def probe(self, host: str) -> TlsObservation:
        """Look at the certificate of one website, or raise ``TlsError``."""


class TlsClient:
    """``TlsProber`` that connects a second time, without verification, if the first is refused."""

    def __init__(self, backend: httpcore.NetworkBackend | None = None) -> None:
        self._backend = backend or guarded.public_internet()
        self._verified = _context()
        self._unverified = _context()
        self._unverified.check_hostname = False
        self._unverified.verify_mode = ssl.CERT_NONE

    def probe(self, host: str) -> TlsObservation:
        failure = None
        try:
            try:
                version, certificate = self._handshake(host, self._verified)
            except httpcore.ConnectError as exc:
                error = certificate_error(exc)
                if error is None:
                    raise
                failure = TlsFailure(error.verify_code, error.verify_message)
                version, certificate = self._handshake(host, self._unverified)
        except (httpcore.NetworkError, httpcore.TimeoutException) as exc:
            raise TlsError(f"{host}: {type(exc).__name__}: {exc}") from exc
        return TlsObservation(version, certificate, failure)

    def _handshake(self, host: str, context: ssl.SSLContext) -> tuple[str, bytes]:
        stream = self._backend.connect_tcp(host, _PORT, _TIMEOUT_SECONDS)
        try:
            stream = stream.start_tls(context, host, _TIMEOUT_SECONDS)
            connection = cast(ssl.SSLObject, stream.get_extra_info("ssl_object"))
            # Positional: httpcore returns the low-level object, which has no keyword arguments.
            return connection.version() or "", connection.getpeercert(True) or b""
        finally:
            stream.close()


def _context() -> ssl.SSLContext:
    """Accept what an old server offers, so that it can be reported. Nothing is sent over it."""
    context = httpx.create_ssl_context()
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("DEFAULT:@SECLEVEL=0")  # OpenSSL 3 refuses TLS 1.0 and 1.1 above level 0
    context.options |= ssl.OP_LEGACY_SERVER_CONNECT
    context.hostname_checks_common_name = False  # like browsers
    return context


def certificate_error(error: BaseException | None) -> ssl.SSLCertVerificationError | None:
    """The refusal of a certificate that caused this error, if any."""
    while error is not None:
        if isinstance(error, ssl.SSLCertVerificationError):
            return error
        error = error.__cause__ or error.__context__
    return None
