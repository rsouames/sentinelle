"""DNS access. Checks depend on the ``Resolver`` protocol, never on dnspython directly."""

import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

import dns.exception
import dns.flags
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset

_TIMEOUT_SECONDS = 10.0


class DnsError(Exception):
    """The answer is unknown (timeout, SERVFAIL...). Not the same thing as "no such record"."""


@dataclass(frozen=True)
class SignedAnswer:
    rrset: dns.rrset.RRset | None
    rrsig: dns.rrset.RRset | None


class Resolver(Protocol):
    def exists(self, name: str) -> bool:
        """Whether the name exists in the DNS, with or without records."""

    def has_address(self, name: str) -> bool:
        """Whether the name has an A or AAAA record."""

    def txt(self, name: str) -> list[str]:
        """TXT records, each joined into one string."""

    def mx(self, name: str) -> list[str]:
        """Mail hosts by preference. Empty for a null MX (RFC 7505)."""

    def zone_apex(self, name: str) -> str:
        """Name of the zone that contains ``name``."""

    def signed(self, name: str, rdtype: str) -> SignedAnswer:
        """Records of one type together with their DNSSEC signatures."""


class DnspythonResolver:
    """``Resolver`` backed by dnspython, using the system name servers by default."""

    def __init__(
        self,
        resolver: dns.resolver.Resolver | None = None,
        *,
        nameservers: Sequence[str] | None = None,
    ) -> None:
        self._resolver = resolver or dns.resolver.Resolver(configure=not nameservers)
        if nameservers:
            self._resolver.nameservers = list(nameservers)
        self._resolver.lifetime = _TIMEOUT_SECONDS
        self._resolver.cache = dns.resolver.LRUCache()
        # CD: get the data even when its signatures are wrong, so that check_dnssec can say so.
        self._resolver.set_flags(dns.flags.RD | dns.flags.CD)
        self._resolver.use_edns(0, dns.flags.DO, 1232)

    def _query(self, name: str, rdtype: str) -> dns.resolver.Answer | None:
        """Return the answer, or None when the name or the record does not exist."""
        try:
            qname = dns.name.from_text(name)
        except dns.exception.DNSException:
            return None  # e.g. an empty label in a mistyped SPF include: it cannot exist
        try:
            return self._resolver.resolve(qname, rdtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return None
        except dns.exception.DNSException as exc:
            raise DnsError(f"{name} {rdtype}: {exc}") from exc

    def exists(self, name: str) -> bool:
        try:
            self._resolver.resolve(dns.name.from_text(name), "SOA")
        except dns.resolver.NXDOMAIN:
            return False
        except dns.resolver.NoAnswer:
            return True
        except dns.exception.DNSException as exc:
            raise DnsError(f"{name} SOA: {exc}") from exc
        return True

    def has_address(self, name: str) -> bool:
        return any(self._query(name, rdtype) is not None for rdtype in ("A", "AAAA"))

    def txt(self, name: str) -> list[str]:
        answer = self._query(name, "TXT")
        return [b"".join(rdata.strings).decode("utf-8", "replace") for rdata in answer or ()]

    def mx(self, name: str) -> list[str]:
        records = sorted(
            (rdata.preference, rdata.exchange.to_text(omit_final_dot=True).lower())
            for rdata in self._query(name, "MX") or ()
            if rdata.exchange != dns.name.root
        )
        return [host for _, host in records]

    def zone_apex(self, name: str) -> str:
        try:
            apex = dns.resolver.zone_for_name(name, resolver=self._resolver)
        except dns.exception.DNSException as exc:
            raise DnsError(f"{name}: cannot find the zone: {exc}") from exc
        return apex.to_text(omit_final_dot=True)

    def signed(self, name: str, rdtype: str) -> SignedAnswer:
        answer = self._query(name, rdtype)
        if answer is None or answer.rrset is None:
            return SignedAnswer(None, None)
        rrsig = answer.response.get_rrset(
            answer.response.answer,
            answer.rrset.name,
            dns.rdataclass.IN,
            dns.rdatatype.RRSIG,
            dns.rdatatype.from_text(rdtype),
        )
        return SignedAnswer(answer.rrset, rrsig)


class DeadlineResolver:
    """Stops asking another ``Resolver`` once the time is up.

    A hostile zone can otherwise answer dozens of lookups, each just before its own timeout.
    """

    def __init__(self, inner: Resolver, seconds: float) -> None:
        self._inner = inner
        self._end = time.monotonic() + seconds

    def _in_time(self) -> Resolver:
        if time.monotonic() >= self._end:
            raise DnsError("the DNS lookups of this check took too long")
        return self._inner

    def exists(self, name: str) -> bool:
        return self._in_time().exists(name)

    def has_address(self, name: str) -> bool:
        return self._in_time().has_address(name)

    def txt(self, name: str) -> list[str]:
        return self._in_time().txt(name)

    def mx(self, name: str) -> list[str]:
        return self._in_time().mx(name)

    def zone_apex(self, name: str) -> str:
        return self._in_time().zone_apex(name)

    def signed(self, name: str, rdtype: str) -> SignedAnswer:
        return self._in_time().signed(name, rdtype)
