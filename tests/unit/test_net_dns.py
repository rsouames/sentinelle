from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from sentinelle.net.dns import DnsError, DnspythonResolver


class StubbedResolver(dns.resolver.Resolver):
    """A real dnspython resolver whose wire exchange is replaced by a canned result."""

    def __init__(self, result: str | Exception) -> None:
        super().__init__(configure=False)
        self.result = result
        self.queries: list[str] = []

    def resolve(self, qname: Any, rdtype: Any = "A", *args: Any, **kwargs: Any) -> Any:
        self.queries.append(str(qname))
        if isinstance(self.result, Exception):
            raise self.result
        query = dns.message.make_query(qname, rdtype)
        response = dns.message.from_text(
            f"id {query.id}\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\n"
            f"{query.question[0]}\n;ANSWER\n{self.result}\n"
        )
        return dns.resolver.Answer(
            dns.name.from_text(str(qname)),
            dns.rdatatype.RdataType.make(rdtype),
            dns.rdataclass.IN,
            response,  # type: ignore[arg-type]
        )


def adapter(result: str | Exception) -> DnspythonResolver:
    return DnspythonResolver(StubbedResolver(result))


def test_joins_the_strings_of_a_long_txt_record() -> None:
    answer = 'example.ch. 60 IN TXT "v=spf1 ip4:192.0.2.1 " "-all"'
    assert adapter(answer).txt("example.ch") == ["v=spf1 ip4:192.0.2.1 -all"]


def test_mx_hosts_are_sorted_by_preference() -> None:
    answer = "example.ch. 60 IN MX 20 b.example.ch.\nexample.ch. 60 IN MX 10 A.example.ch."
    assert adapter(answer).mx("example.ch") == ["a.example.ch", "b.example.ch"]


def test_a_null_mx_means_no_mail_host() -> None:
    assert adapter("example.ch. 60 IN MX 0 .").mx("example.ch") == []


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
def test_absent_records_are_an_empty_answer(error: Exception) -> None:
    resolver = adapter(error)
    assert resolver.txt("example.ch") == []
    assert resolver.mx("example.ch") == []
    assert not resolver.has_address("example.ch")
    assert resolver.signed("example.ch", "DS").rrset is None


@pytest.mark.parametrize(
    "error", [dns.exception.Timeout(), dns.resolver.NoNameservers(), dns.exception.FormError()]
)
def test_resolution_failures_are_errors_not_absent_records(error: Exception) -> None:
    # Confusing the two would report "SPF missing" during a DNS outage.
    with pytest.raises(DnsError, match=r"example\.ch"):
        adapter(error).txt("example.ch")


def test_exists_is_false_only_for_nxdomain() -> None:
    assert not adapter(dns.resolver.NXDOMAIN()).exists("example.ch")
    assert adapter(dns.resolver.NoAnswer()).exists("example.ch")


def test_a_name_that_cannot_exist_has_no_records() -> None:
    assert adapter(dns.exception.Timeout()).txt("bad..name") == []


def test_names_are_absolute_so_search_suffixes_never_apply() -> None:
    stub = StubbedResolver(dns.resolver.NoAnswer())
    DnspythonResolver(stub).txt("example.ch")
    assert stub.queries == ["example.ch."]


def test_signed_answers_come_with_their_signature() -> None:
    answer = (
        'example.ch. 60 IN TXT "x"\n'
        "example.ch. 60 IN RRSIG TXT 13 2 60 20300101000000 20200101000000 1 example.ch. AAAA"
    )
    signed = adapter(answer).signed("example.ch", "TXT")
    assert signed.rrset is not None
    assert signed.rrsig is not None


def test_queries_ask_for_signatures_without_upstream_validation() -> None:
    # Without CD, a validating resolver hides a broken DNSSEC setup behind SERVFAIL.
    stub = StubbedResolver(dns.resolver.NoAnswer())
    DnspythonResolver(stub)
    assert stub.flags is not None
    assert stub.flags & dns.flags.CD
    assert stub.ednsflags & dns.flags.DO
