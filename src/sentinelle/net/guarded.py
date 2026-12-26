"""Connections to servers that are not trusted: public addresses only, within one deadline."""

import socket
import ssl
import time
from collections.abc import Callable, Iterable, Sequence
from ipaddress import ip_address

import httpcore

from sentinelle.net.addresses import is_public

_DEADLINE_SECONDS = 20.0  # for a whole connection


def resolve(host: str, port: int) -> list[str]:
    """Addresses of a host, in the order preferred by the system."""
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise httpcore.ConnectError(f"cannot resolve {host}: {exc}") from exc
    return [str(address[0]) for *_, address in answers]


class _Deadline:
    def __init__(self, seconds: float, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._end = clock() + seconds

    def cap(self, timeout: float | None, error: type[Exception]) -> float:
        """Shorten a timeout to the time that is left, or raise ``error`` if there is none."""
        left = self._end - self._clock()
        if left <= 0:
            raise error("the server took too long to answer")
        return left if timeout is None else min(timeout, left)


class GuardedBackend(httpcore.NetworkBackend):
    """Opens each connection to an address it has checked itself.

    Without the deadline, a server that sends one byte from time to time never times out. The name
    is not resolved again after the check: its owner could give a different answer.
    """

    def __init__(
        self,
        *,
        deadline_seconds: float,
        inner: httpcore.NetworkBackend,
        resolve: Callable[[str, int], Sequence[str]],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._deadline_seconds = deadline_seconds
        self._inner = inner
        self._resolve = resolve
        self._clock = clock

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        deadline = _Deadline(self._deadline_seconds, self._clock)
        failure = httpcore.ConnectError(f"{host} has no public address")
        for address in self._resolve(host, port):
            if not is_public(ip_address(address)):
                continue
            left = deadline.cap(timeout, httpcore.ConnectTimeout)
            try:
                stream = self._inner.connect_tcp(address, port, left, local_address, socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                failure = httpcore.ConnectError(f"{host} ({address}): {exc}")
            else:
                return _DeadlineStream(stream, deadline)
        raise failure


def public_internet() -> GuardedBackend:
    """The backend for real connections."""
    return GuardedBackend(
        deadline_seconds=_DEADLINE_SECONDS, inner=httpcore.SyncBackend(), resolve=resolve
    )


class _DeadlineStream(httpcore.NetworkStream):
    def __init__(self, inner: httpcore.NetworkStream, deadline: _Deadline) -> None:
        self._inner = inner
        self._deadline = deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, self._deadline.cap(timeout, httpcore.ReadTimeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, self._deadline.cap(timeout, httpcore.WriteTimeout))

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        left = self._deadline.cap(timeout, httpcore.ConnectTimeout)
        stream = self._inner.start_tls(ssl_context, server_hostname, left)
        return _DeadlineStream(stream, self._deadline)

    def close(self) -> None:
        self._inner.close()

    def get_extra_info(self, info: str) -> object:
        return self._inner.get_extra_info(info)
