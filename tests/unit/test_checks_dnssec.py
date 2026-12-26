"""The zone below is really signed, with a key generated for each test session."""

from dataclasses import dataclass

import dns.dnssec
import dns.dnssectypes
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from sentinelle.checks.context import CheckContext
from sentinelle.checks.dnssec import check_dnssec
from sentinelle.models import Finding
from sentinelle.net.dns import DnsError, SignedAnswer
from tests.fakes import FakeHttp, FakeResolver, FakeTls

DOMAIN = "example.ch"
ZONE = dns.name.from_text(DOMAIN)


@dataclass
class SignedZone:
    ds: SignedAnswer
    dnskey: SignedAnswer
    soa: SignedAnswer

    def answers(self) -> dict[tuple[str, str], SignedAnswer]:
        return {
            (DOMAIN, "DS"): self.ds,
            (DOMAIN, "DNSKEY"): self.dnskey,
            (DOMAIN, "SOA"): self.soa,
        }


def make_zone(*, lifetime: int = 3600, inception: int | None = None) -> SignedZone:
    private = ec.generate_private_key(ec.SECP256R1())
    key = dns.dnssec.make_dnskey(private.public_key(), dns.dnssectypes.Algorithm.ECDSAP256SHA256)

    def sign(rrset: dns.rrset.RRset) -> SignedAnswer:
        rrsig = dns.dnssec.sign(
            rrset,
            private,
            ZONE,
            key,
            inception=inception,
            lifetime=None if inception is not None else lifetime,
            expiration=inception + lifetime if inception is not None else None,
        )
        return SignedAnswer(rrset, dns.rrset.from_rdata(ZONE, 60, rrsig))

    soa_text = "ns.example.ch. hostmaster.example.ch. 1 3600 600 86400 60"
    return SignedZone(
        ds=SignedAnswer(
            dns.rrset.from_rdata(ZONE, 60, dns.dnssec.make_ds(ZONE, key, "SHA256")), None
        ),
        dnskey=sign(dns.rrset.from_rdata(ZONE, 60, key)),
        soa=sign(dns.rrset.from_text(ZONE, 60, "IN", "SOA", soa_text)),
    )


def run(answers: dict[tuple[str, str], SignedAnswer], domain: str = DOMAIN) -> list[Finding]:
    resolver = FakeResolver(signed=answers, apexes={"eaux.example.ch": DOMAIN})
    return check_dnssec(domain, CheckContext(resolver, FakeHttp(), FakeTls()))


def ids(findings: list[Finding]) -> list[str]:
    return [finding.check_id for finding in findings]


def test_a_correctly_signed_zone_is_fine() -> None:
    assert run(make_zone().answers()) == []


def test_a_name_inside_a_signed_zone_is_fine() -> None:
    assert run(make_zone().answers(), "eaux.example.ch") == []


def test_a_zone_without_ds_is_unsigned() -> None:
    assert ids(run({})) == ["dns.dnssec.unsigned"]


def test_a_ds_that_matches_no_key_is_broken() -> None:
    zone = make_zone()
    zone.ds = make_zone().ds
    assert ids(run(zone.answers())) == ["dns.dnssec.broken"]


def test_a_signature_by_another_key_is_broken() -> None:
    zone = make_zone()
    zone.soa = SignedAnswer(zone.soa.rrset, make_zone().soa.rrsig)
    assert ids(run(zone.answers())) == ["dns.dnssec.broken"]


def test_expired_signatures_are_broken() -> None:
    assert ids(run(make_zone(inception=1_600_000_000).answers())) == ["dns.dnssec.broken"]


@pytest.mark.parametrize("rdtype", ["DNSKEY", "SOA"])
def test_missing_signatures_are_broken(rdtype: str) -> None:
    answers = make_zone().answers()
    answers[(DOMAIN, rdtype)] = SignedAnswer(answers[(DOMAIN, rdtype)].rrset, None)
    assert ids(run(answers)) == ["dns.dnssec.broken"]


def test_a_dns_failure_is_an_error() -> None:
    with pytest.raises(DnsError):
        check_dnssec(DOMAIN, CheckContext(FakeResolver(failing=[DOMAIN]), FakeHttp(), FakeTls()))
