"""What a passive check is allowed to use: DNS lookups and HTTPS GET, nothing else."""

from dataclasses import dataclass

from sentinelle.net.dns import Resolver
from sentinelle.net.http import HttpGetter


@dataclass(frozen=True)
class CheckContext:
    resolver: Resolver
    http: HttpGetter
