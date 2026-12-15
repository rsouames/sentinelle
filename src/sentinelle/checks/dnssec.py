"""DNSSEC check: is the zone signed, and do its signatures hold?

The DS record is taken as given by the resolver; the chain above it (TLD, root) is not validated.
"""

import dns.dnssec
import dns.exception
import dns.name
import dns.rdata
import dns.rrset

from sentinelle.catalog import make_finding
from sentinelle.checks.context import CheckContext
from sentinelle.models import Finding


def check_dnssec(domain: str, context: CheckContext) -> list[Finding]:
    apex = context.resolver.zone_apex(domain)
    ds = context.resolver.signed(apex, "DS").rrset
    if ds is None:
        return [make_finding("dns.dnssec.unsigned", domain, zone=apex)]

    def broken(reason: str) -> list[Finding]:
        return [make_finding("dns.dnssec.broken", domain, zone=apex, reason=reason)]

    dnskey = context.resolver.signed(apex, "DNSKEY")
    if dnskey.rrset is None:
        return broken("DS record at the parent but no DNSKEY in the zone")
    zone = dns.name.from_text(apex)
    trusted = _keys_matching(zone, dnskey.rrset, ds)
    if not trusted:
        return broken("no DNSKEY matches the DS record of the parent zone")
    # The parent vouches for some keys; those sign the key set, which signs the rest of the zone.
    steps = (
        ("DNSKEY", dnskey, dns.rrset.from_rdata_list(zone, dnskey.rrset.ttl, trusted)),
        ("SOA", context.resolver.signed(apex, "SOA"), dnskey.rrset),
    )
    for label, answer, keys in steps:
        if answer.rrset is None or answer.rrsig is None:
            return broken(f"{label} is not signed")
        try:
            dns.dnssec.validate(answer.rrset, answer.rrsig, {zone: keys})
        except dns.exception.DNSException as exc:
            return broken(f"{label}: {exc}")
    return []


def _keys_matching(
    zone: dns.name.Name, keys: dns.rrset.RRset, ds_records: dns.rrset.RRset
) -> list[dns.rdata.Rdata]:
    """Keys of the zone that the parent vouches for."""
    matching = []
    for key in keys:
        for ds in ds_records:
            try:
                candidate = dns.dnssec.make_ds(
                    zone, key, ds.digest_type, policy=dns.dnssec.allow_all_policy
                )
            except dns.exception.UnsupportedAlgorithm:
                continue
            if candidate == ds:
                matching.append(key)
                break
    return matching
