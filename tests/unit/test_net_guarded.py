"""The network layer under HttpClient: public addresses only, and one deadline per connection."""

import ssl
from collections.abc import Iterable

import httpcore
import pytest

from sentinelle.net.guarded import GuardedBackend

PUBLIC = "8.8.8.8"


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class SlowStream(httpcore.NetworkStream):
    """Sends one byte per read, each after ``delay`` seconds."""

    def __init__(self, clock: Clock, delay: float) -> None:
        self._clock = clock
        self._delay = delay
        self.timeouts: list[float | None] = []

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        self.timeouts.append(timeout)
        self._clock.now += self._delay
        return b"a"

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.timeouts.append(timeout)

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        self.timeouts.append(timeout)
        return self

    def close(self) -> None:
        pass


class RecordingBackend(httpcore.NetworkBackend):
    def __init__(self, stream: httpcore.NetworkStream, unreachable: Iterable[str] = ()) -> None:
        self._stream = stream
        self._unreachable = set(unreachable)
        self.hosts: list[str] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        self.hosts.append(host)
        if host in self._unreachable:
            raise httpcore.ConnectError("refused")
        return self._stream


def guarded(
    *addresses: str, delay: float = 1.0, unreachable: Iterable[str] = ()
) -> tuple[GuardedBackend, RecordingBackend, SlowStream]:
    clock = Clock()
    stream = SlowStream(clock, delay)
    inner = RecordingBackend(stream, unreachable)
    backend = GuardedBackend(
        deadline_seconds=10, inner=inner, resolve=lambda host, port: list(addresses), clock=clock
    )
    return backend, inner, stream


@pytest.mark.parametrize("tls", [False, True])
def test_a_server_that_drips_bytes_is_cut_off_at_the_deadline(tls: bool) -> None:
    backend, _, _ = guarded(PUBLIC)
    stream = backend.connect_tcp("a.ch", 443)
    if tls:
        stream = stream.start_tls(ssl.create_default_context(), "a.ch", 10)
    for _ in range(10):
        stream.read(1, timeout=10)
    with pytest.raises(httpcore.ReadTimeout):
        stream.read(1, timeout=10)


def test_each_operation_only_gets_the_time_that_is_left() -> None:
    backend, _, inner_stream = guarded(PUBLIC, delay=4)
    stream = backend.connect_tcp("a.ch", 443)
    stream.write(b"x", timeout=10)
    stream.read(1, timeout=10)
    stream.read(1, timeout=3)
    stream.read(1, timeout=10)
    assert inner_stream.timeouts == [10, 10, 3, 2]


def test_connects_to_the_address_that_was_checked_not_to_the_name() -> None:
    # Resolving the name again would let its owner answer differently the second time.
    backend, inner, _ = guarded(PUBLIC)
    backend.connect_tcp("a.ch", 443)
    assert inner.hosts == [PUBLIC]


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fe80::1"])
def test_never_connects_to_an_address_that_is_not_public(address: str) -> None:
    backend, inner, _ = guarded(address)
    with pytest.raises(httpcore.ConnectError, match="public"):
        backend.connect_tcp("a.ch", 443)
    assert inner.hosts == []


def test_tries_the_next_address_when_one_is_unreachable() -> None:
    backend, inner, _ = guarded("10.0.0.5", PUBLIC, "8.8.4.4", unreachable=[PUBLIC])
    backend.connect_tcp("a.ch", 443)
    assert inner.hosts == [PUBLIC, "8.8.4.4"]


def test_reports_the_failure_when_every_address_is_unreachable() -> None:
    backend, _, _ = guarded(PUBLIC, unreachable=[PUBLIC])
    with pytest.raises(httpcore.ConnectError, match="refused"):
        backend.connect_tcp("a.ch", 443)
