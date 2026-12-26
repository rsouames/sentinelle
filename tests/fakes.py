"""In-memory replacements for the network adapters."""

from collections.abc import Iterable, Mapping, Sequence

from sentinelle.net.dns import DnsError, SignedAnswer
from sentinelle.net.http import HttpError, HttpResponse
from sentinelle.net.tls import TlsError, TlsObservation


class FakeResolver:
    """Answers from dictionaries. Names listed in ``failing`` behave like a DNS timeout."""

    def __init__(
        self,
        *,
        txt: Mapping[str, Sequence[str]] | None = None,
        mx: Mapping[str, Sequence[str]] | None = None,
        addresses: Iterable[str] = (),
        signed: Mapping[tuple[str, str], SignedAnswer] | None = None,
        apexes: Mapping[str, str] | None = None,
        missing: Iterable[str] = (),
        failing: Iterable[str] = (),
    ) -> None:
        self._txt = txt or {}
        self._mx = mx or {}
        self._addresses = set(addresses)
        self._signed = signed or {}
        self._apexes = apexes or {}
        self._missing = set(missing)
        self._failing = set(failing)

    def _check(self, name: str) -> None:
        if name in self._failing:
            raise DnsError(f"{name}: timeout")

    def exists(self, name: str) -> bool:
        self._check(name)
        return name not in self._missing

    def has_address(self, name: str) -> bool:
        self._check(name)
        return name in self._addresses

    def txt(self, name: str) -> list[str]:
        self._check(name)
        return list(self._txt.get(name, ()))

    def mx(self, name: str) -> list[str]:
        self._check(name)
        return list(self._mx.get(name, ()))

    def zone_apex(self, name: str) -> str:
        self._check(name)
        return self._apexes.get(name, name)

    def signed(self, name: str, rdtype: str) -> SignedAnswer:
        self._check(name)
        return self._signed.get((name, rdtype), SignedAnswer(None, None))


class FakeHttp:
    """Serves canned responses or raises canned errors; unknown URLs are unreachable."""

    def __init__(self, pages: Mapping[str, HttpResponse | HttpError] | None = None) -> None:
        self._pages = pages or {}

    def get(self, url: str) -> HttpResponse:
        page = self._pages.get(url, HttpError(f"{url}: unreachable"))
        if isinstance(page, HttpError):
            raise page
        return page


class FakeTls:
    """Shows canned certificates or raises canned errors; unknown hosts are unreachable."""

    def __init__(self, hosts: Mapping[str, TlsObservation | TlsError] | None = None) -> None:
        self._hosts = hosts or {}

    def probe(self, host: str) -> TlsObservation:
        seen = self._hosts.get(host, TlsError(f"{host}: unreachable"))
        if isinstance(seen, TlsError):
            raise seen
        return seen
