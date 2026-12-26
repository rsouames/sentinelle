"""TlsClient, through real handshakes that stay in memory."""

import ssl
import warnings
from collections.abc import Iterable
from pathlib import Path

import httpcore
import pytest
from cryptography.hazmat.primitives import serialization

from sentinelle.net.tls import TlsClient, TlsError
from tests.certificates import Authority, Leaf


class MemoryStream(httpcore.NetworkStream):
    """Hands the client over to a TLS server that lives in the same process."""

    def __init__(self, server: ssl.SSLContext, closed: list[bool]) -> None:
        self._server_context = server
        self._closed = closed
        self._tls: ssl.SSLObject | None = None

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = ssl_context.wrap_bio(to_client, to_server, server_hostname=server_hostname)
        server = self._server_context.wrap_bio(to_server, to_client, server_side=True)
        try:
            for _ in range(5):
                for side in (client, server):
                    try:
                        side.do_handshake()
                    except ssl.SSLWantReadError:
                        continue
        except ssl.SSLError as exc:
            raise httpcore.ConnectError(str(exc)) from exc  # like httpcore's own backend
        self._tls = client
        return self

    def get_extra_info(self, info: str) -> object:
        # Like httpcore's own backend: the low-level object, whose methods differ slightly.
        return self._tls._sslobj if self._tls and info == "ssl_object" else None  # type: ignore[attr-defined]

    def close(self) -> None:
        self._closed.append(True)


class MemoryBackend(httpcore.NetworkBackend):
    def __init__(self, server: ssl.SSLContext) -> None:
        self._server = server
        self.connections: list[tuple[str, int]] = []
        self.closed: list[bool] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.connections.append((host, port))
        return MemoryStream(self._server, self.closed)


@pytest.fixture
def authority(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Authority:
    root = Authority("Root")
    file = tmp_path / "root.pem"
    file.write_bytes(root.certificate.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("SSL_CERT_FILE", str(file))
    return root


def test_a_good_certificate_needs_one_connection(authority: Authority, tmp_path: Path) -> None:
    leaf = Leaf(authority)
    backend = MemoryBackend(leaf.server_context(tmp_path))
    seen = TlsClient(backend).probe("a.ch")
    assert (seen.version, seen.certificate, seen.failure) == ("TLSv1.3", leaf.der, None)
    assert backend.connections == [("a.ch", 443)]
    assert backend.closed == [True]


@pytest.mark.parametrize(
    ("names", "days", "code"),
    [(("other.ch",), 60, 62), (("a.ch",), -1, 10)],
)
def test_a_bad_certificate_is_still_returned(
    authority: Authority, tmp_path: Path, names: tuple[str, ...], days: int, code: int
) -> None:
    leaf = Leaf(authority, names=names, end=days)
    backend = MemoryBackend(leaf.server_context(tmp_path))
    seen = TlsClient(backend).probe("a.ch")
    assert seen.certificate == leaf.der
    assert seen.failure is not None
    assert seen.failure.code == code
    assert seen.failure.reason
    assert len(backend.connections) == 2


def test_an_incomplete_chain_is_a_failure(authority: Authority, tmp_path: Path) -> None:
    leaf = Leaf(Authority("Intermediate", authority))
    complete = MemoryBackend(leaf.server_context(tmp_path))
    assert TlsClient(complete).probe("a.ch").failure is None
    incomplete = MemoryBackend(leaf.server_context(tmp_path, send_issuer=False))
    assert TlsClient(incomplete).probe("a.ch").failure is not None


def test_the_common_name_is_not_enough(authority: Authority, tmp_path: Path) -> None:
    # Browsers have ignored it for years.
    leaf = Leaf(authority, names=(), common_name="a.ch")
    seen = TlsClient(MemoryBackend(leaf.server_context(tmp_path))).probe("a.ch")
    assert seen.failure is not None
    assert seen.failure.code == 62


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1])
def test_a_server_limited_to_an_old_version_is_seen(
    authority: Authority, tmp_path: Path, version: ssl.TLSVersion
) -> None:
    server = Leaf(authority).server_context(tmp_path)
    server.set_ciphers("DEFAULT:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        server.minimum_version = server.maximum_version = version
    seen = TlsClient(MemoryBackend(server)).probe("a.ch")
    assert seen.version == {"TLSv1": "TLSv1", "TLSv1_1": "TLSv1.1"}[version.name]
    assert seen.failure is None


def test_a_failed_handshake_is_an_error_not_a_finding(authority: Authority, tmp_path: Path) -> None:
    server = Leaf(authority).server_context(tmp_path)
    server.maximum_version = ssl.TLSVersion.TLSv1_2
    server.set_ciphers("PSK")  # nothing in common with the client
    with pytest.raises(TlsError, match=r"a\.ch"):
        TlsClient(MemoryBackend(server)).probe("a.ch")


def test_real_connections_go_through_the_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sentinelle.net.guarded.resolve", lambda host, port: ["127.0.0.1"])
    with pytest.raises(TlsError, match="public"):
        TlsClient().probe("a.ch")
