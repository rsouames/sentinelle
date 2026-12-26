import base64

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sentinelle.checks import email
from sentinelle.checks.context import CheckContext
from sentinelle.models import Finding, Severity
from sentinelle.net.dns import DnsError
from sentinelle.net.http import HttpCertificateError, HttpError, HttpResponse
from tests.fakes import FakeHttp, FakeResolver, FakeTls

DOMAIN = "example.ch"
MX = {DOMAIN: ["mail.example.ch"]}


def ids(findings: list[Finding]) -> list[str]:
    return [finding.check_id for finding in findings]


# --- MX


def test_mx_present_is_fine() -> None:
    assert email.check_mx(DOMAIN, CheckContext(FakeResolver(mx=MX), FakeHttp(), FakeTls())) == []


def test_mx_absent_is_reported_as_information() -> None:
    (finding,) = email.check_mx(DOMAIN, CheckContext(FakeResolver(), FakeHttp(), FakeTls()))
    assert (finding.check_id, finding.severity) == ("email.mx.none", Severity.INFO)


# --- SPF


def spf(*records: str, **zones: str) -> list[Finding]:
    txt: dict[str, list[str]] = {DOMAIN: list(records)}
    txt |= {name.replace("_", "."): [text] for name, text in zones.items()}
    return email.check_spf(DOMAIN, CheckContext(FakeResolver(txt=txt), FakeHttp(), FakeTls()))


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        (["v=spf1 mx -all"], []),
        (["unrelated", "v=spf1 mx -all"], []),
        (["unrelated"], ["email.spf.missing"]),
        (["v=spf1 -all", "v=spf1 mx -all"], ["email.spf.multiple"]),
        (["v=spf1 oops -all"], ["email.spf.syntax"]),
        (["v=spf1 mx +all"], ["email.spf.all_pass"]),
        (["v=spf1 mx all"], ["email.spf.all_pass"]),
        (["v=spf1 mx ?all"], ["email.spf.all_weak"]),
        (["v=spf1 mx"], ["email.spf.all_weak"]),
        (["v=spf1 mx ~all"], ["email.spf.softfail"]),
        (["v=spf1 ptr -all"], ["email.spf.ptr"]),
        (["v=spf1 ip4:0.0.0.0/0 -all"], ["email.spf.too_permissive"]),
        (["v=spf1 include:gone.ch -all"], ["email.spf.broken_include"]),
        (["v=spf1" + " a:x.ch" * 10 + " -all"], []),
        (["v=spf1" + " a:x.ch" * 11 + " -all"], ["email.spf.too_many_lookups"]),
    ],
)
def test_spf_rules(records: list[str], expected: list[str]) -> None:
    assert ids(spf(*records)) == expected


def test_spf_redirect_with_a_strict_target_is_fine() -> None:
    assert spf("v=spf1 redirect=a.ch", a_ch="v=spf1 mx -all") == []


def test_spf_evidence_shows_the_record_to_the_it_provider() -> None:
    (finding,) = spf("v=spf1 mx ~all")
    assert finding.evidence["record"] == "v=spf1 mx ~all"


def test_spf_does_not_hide_a_dns_failure_in_an_include() -> None:
    resolver = FakeResolver(txt={DOMAIN: ["v=spf1 include:a.ch -all"]}, failing=["a.ch"])
    with pytest.raises(DnsError):
        email.check_spf(DOMAIN, CheckContext(resolver, FakeHttp(), FakeTls()))


# --- DMARC


def dmarc(txt: dict[str, list[str]], domain: str = DOMAIN) -> list[Finding]:
    return email.check_dmarc(domain, CheckContext(FakeResolver(txt=txt), FakeHttp(), FakeTls()))


RUA = "rua=mailto:d@example.ch"


@pytest.mark.parametrize(
    ("records", "expected"),
    [
        ([f"v=DMARC1; p=reject; {RUA}"], []),
        ([], ["email.dmarc.missing"]),
        (["unrelated"], ["email.dmarc.missing"]),
        (["v=DMARC1; p=block"], ["email.dmarc.invalid"]),
        ([f"v=DMARC1; p=none; {RUA}", f"v=DMARC1; p=reject; {RUA}"], ["email.dmarc.invalid"]),
        ([f"v=DMARC1; p=none; {RUA}"], ["email.dmarc.policy_none"]),
        ([f"v=DMARC1; p=quarantine; {RUA}"], ["email.dmarc.policy_quarantine"]),
        ([f"v=DMARC1; p=reject; pct=20; {RUA}"], ["email.dmarc.pct_partial"]),
        ([f"v=DMARC1; p=reject; sp=none; {RUA}"], ["email.dmarc.sp_weaker"]),
        (["v=DMARC1; p=reject"], ["email.dmarc.no_rua"]),
    ],
)
def test_dmarc_rules(records: list[str], expected: list[str]) -> None:
    assert ids(dmarc({f"_dmarc.{DOMAIN}": records})) == expected


def test_a_subdomain_inherits_the_subdomain_policy_of_its_parent() -> None:
    txt = {f"_dmarc.{DOMAIN}": [f"v=DMARC1; p=reject; sp=none; {RUA}"]}
    (finding,) = dmarc(txt, "eaux.example.ch")
    assert finding.check_id == "email.dmarc.policy_none"
    assert finding.target == "eaux.example.ch"


def test_dmarc_lookup_never_asks_the_top_level_domain() -> None:
    assert ids(dmarc({"_dmarc.ch": [f"v=DMARC1; p=reject; {RUA}"]})) == ["email.dmarc.missing"]


# --- DKIM


def dkim_record(bits: int) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; p={base64.b64encode(der).decode()}"


def dkim(txt: dict[str, list[str]], mx: dict[str, list[str]] = MX) -> list[Finding]:
    return email.check_dkim(
        DOMAIN, CheckContext(FakeResolver(txt=txt, mx=mx), FakeHttp(), FakeTls())
    )


def test_dkim_with_a_strong_key_is_fine() -> None:
    assert dkim({f"selector1._domainkey.{DOMAIN}": [dkim_record(2048)]}) == []


def test_dkim_not_found_is_only_information_because_selectors_cannot_be_listed() -> None:
    (finding,) = dkim({})
    assert (finding.check_id, finding.severity) == ("email.dkim.not_found", Severity.INFO)


def test_dkim_key_of_1024_bits_is_medium() -> None:
    name = f"google._domainkey.{DOMAIN}"
    (finding,) = dkim({name: [dkim_record(1024)]})
    assert (finding.check_id, finding.severity) == ("email.dkim.weak_key", Severity.MEDIUM)
    assert finding.target == name


def test_dkim_key_below_1024_bits_is_high(monkeypatch: pytest.MonkeyPatch) -> None:
    # The cryptography library no longer generates such keys, so only the size is simulated.
    monkeypatch.setattr(email, "parse_dkim_key", lambda _: email.DkimKey("rsa", 768))
    (finding,) = dkim({f"k1._domainkey.{DOMAIN}": ["v=DKIM1; p=x"]})
    assert finding.severity is Severity.HIGH


def test_dkim_is_not_expected_from_a_domain_without_mail() -> None:
    assert dkim({}, mx={}) == []


# --- MTA-STS and TLS-RPT

POLICY_URL = f"https://mta-sts.{DOMAIN}/.well-known/mta-sts.txt"
POLICY = "version: STSv1\r\nmode: enforce\r\nmx: *.example.ch\r\nmax_age: 604800\r\n"


def mta_sts(
    page: HttpResponse | HttpError | None = None,
    *,
    records: tuple[str, ...] = ("v=STSv1; id=1",),
    mx: dict[str, list[str]] = MX,
    has_host: bool = True,
) -> list[Finding]:
    resolver = FakeResolver(
        txt={f"_mta-sts.{DOMAIN}": records},
        mx=mx,
        addresses=[f"mta-sts.{DOMAIN}"] if has_host else [],
    )
    http = FakeHttp({POLICY_URL: page} if page else {})
    return email.check_mta_sts(DOMAIN, CheckContext(resolver, http, FakeTls()))


def policy(text: str) -> HttpResponse:
    return HttpResponse(200, text)


def test_mta_sts_enforced_is_fine() -> None:
    assert mta_sts(policy(POLICY)) == []


def test_mta_sts_without_record_is_missing() -> None:
    assert ids(mta_sts(records=())) == ["email.mta_sts.missing"]


def test_mta_sts_mode_none_counts_as_missing() -> None:
    assert ids(mta_sts(policy(POLICY.replace("enforce", "none")))) == ["email.mta_sts.missing"]


def test_mta_sts_in_testing_mode() -> None:
    assert ids(mta_sts(policy(POLICY.replace("enforce", "testing")))) == ["email.mta_sts.testing"]


@pytest.mark.parametrize(
    "page",
    [
        HttpResponse(404, ""),
        HttpResponse(301, POLICY),
        policy("<html></html>"),
        policy(POLICY.replace("STSv1", "STSv9")),
        policy(POLICY.replace("enforce", "on")),
        policy(POLICY.replace("604800", "soon")),
        policy(POLICY.replace("mx: *.example.ch\r\n", "")),
        policy(POLICY.replace("*.example.ch", "mx.other.ch")),
        HttpCertificateError("self-signed"),
    ],
)
def test_mta_sts_with_an_unusable_policy_is_invalid(page: HttpResponse | HttpError) -> None:
    assert ids(mta_sts(page)) == ["email.mta_sts.invalid"]


def test_mta_sts_wildcard_covers_exactly_one_label() -> None:
    findings = mta_sts(policy(POLICY), mx={DOMAIN: ["a.b.example.ch"]})
    assert ids(findings) == ["email.mta_sts.invalid"]


def test_mta_sts_record_without_policy_host_is_invalid() -> None:
    assert ids(mta_sts(has_host=False)) == ["email.mta_sts.invalid"]


def test_mta_sts_policy_temporarily_unreachable_is_an_error_not_a_finding() -> None:
    with pytest.raises(HttpError):
        mta_sts()


def test_mta_sts_is_not_expected_from_a_domain_without_mail() -> None:
    assert mta_sts(records=(), mx={}) == []


def tls_rpt(records: list[str], mx: dict[str, list[str]] = MX) -> list[Finding]:
    resolver = FakeResolver(txt={f"_smtp._tls.{DOMAIN}": records}, mx=mx)
    return email.check_tls_rpt(DOMAIN, CheckContext(resolver, FakeHttp(), FakeTls()))


def test_tls_rpt() -> None:
    assert tls_rpt(["v=TLSRPTv1; rua=mailto:t@example.ch"]) == []
    assert ids(tls_rpt([])) == ["email.tls_rpt.missing"]
    assert tls_rpt([], mx={}) == []
