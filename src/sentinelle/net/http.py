"""Plain HTTPS GET requests: no authentication, no redirects, bounded time and size."""

import ssl
from dataclasses import dataclass
from typing import Protocol

import httpcore
import httpx

from sentinelle import __version__
from sentinelle.net import guarded

MAX_BODY_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 10.0  # for each network operation
_DEADLINE_SECONDS = 20.0  # for the whole request


class HttpError(Exception):
    """No response was obtained. Says nothing about the quality of the site."""


class HttpCertificateError(HttpError):
    """The server was reached but its certificate is not valid for this name."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    text: str


class HttpGetter(Protocol):
    def get(self, url: str) -> HttpResponse:
        """Fetch one URL, or raise ``HttpError``."""


def _guarded_transport() -> httpx.HTTPTransport:
    transport = httpx.HTTPTransport()
    # httpx has no public option for the network backend of its connection pool.
    transport._pool = httpcore.ConnectionPool(
        ssl_context=httpx.create_ssl_context(),
        max_keepalive_connections=0,  # the deadline is per connection, so never reuse one
        network_backend=guarded.GuardedBackend(
            deadline_seconds=_DEADLINE_SECONDS,
            inner=httpcore.SyncBackend(),
            resolve=guarded.resolve,
        ),
    )
    return transport


class HttpClient:
    """``HttpGetter`` backed by httpx. Ignores proxy settings: a proxy would bypass the guard."""

    def __init__(self, transport: httpx.BaseTransport | None = None) -> None:
        self._client = httpx.Client(
            transport=transport or _guarded_transport(),
            trust_env=False,
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={
                "User-Agent": f"sentinelle/{__version__} (passive posture check)",
                "Accept-Encoding": "identity",
            },
        )

    def get(self, url: str) -> HttpResponse:
        body = b""
        try:
            with self._client.stream("GET", url) as response:
                # A tiny compressed reply can expand to gigabytes before the size is checked.
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise HttpError(f"{url}: compressed reply, although none was accepted")
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) >= MAX_BODY_BYTES:
                        break
        except httpx.HTTPError as exc:
            if _is_certificate_error(exc):
                raise HttpCertificateError(f"{url}: {exc}") from exc
            raise HttpError(f"{url}: {type(exc).__name__}: {exc}") from exc
        return HttpResponse(response.status_code, body[:MAX_BODY_BYTES].decode("utf-8", "replace"))


def _is_certificate_error(error: BaseException | None) -> bool:
    while error is not None:
        if isinstance(error, ssl.SSLCertVerificationError):
            return True
        error = error.__cause__ or error.__context__
    return False
