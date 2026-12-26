"""What a passive check may use: DNS lookups, TLS handshakes and HTTPS GET, nothing else."""

from dataclasses import dataclass

from sentinelle.net.dns import Resolver
from sentinelle.net.http import HttpGetter
from sentinelle.net.tls import TlsProber


@dataclass(frozen=True)
class CheckContext:
    resolver: Resolver
    http: HttpGetter
    tls: TlsProber
    sites: frozenset[str] = frozenset()  # websites being checked: a redirect may lead to them
