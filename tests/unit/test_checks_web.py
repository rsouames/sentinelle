import pytest

from sentinelle.checks import web
from sentinelle.checks.context import CheckContext
from sentinelle.models import Finding, Severity
from sentinelle.net.http import HttpError, HttpResponse
from sentinelle.net.tls import TlsError, TlsFailure, TlsObservation
from tests.certificates import Leaf
from tests.fakes import FakeHttp, FakeResolver, FakeTls

HOST = "a.ch"
URL = "https://a.ch/"


def ids(findings: list[Finding]) -> list[str]:
    assert {finding.target for finding in findings} <= {HOST}
    return [finding.check_id for finding in findings]


# --- certificate and protocol -------------------------------------------------------------------


def tls(leaf: Leaf, code: int | None = None, version: str = "TLSv1.3") -> list[Finding]:
    failure = None if code is None else TlsFailure(code, "reason")
    return tls_seen(TlsObservation(version, leaf.der, failure))


def tls_seen(seen: TlsObservation) -> list[Finding]:
    context = CheckContext(FakeResolver(), FakeHttp(), FakeTls({HOST: seen}))
    return web.check_tls(HOST, context)


def test_a_good_certificate_has_no_finding() -> None:
    assert tls(Leaf()) == []


@pytest.mark.parametrize(
    ("leaf", "code", "expected"),
    [
        (Leaf(start=-90, end=-1), 10, ["web.tls.expired"]),
        (Leaf(names=("b.ch",)), 62, ["web.tls.wrong_name"]),
        (Leaf(), 18, ["web.tls.untrusted"]),
        (Leaf(), 20, ["web.tls.untrusted"]),
        (Leaf(start=5), 9, ["web.tls.untrusted"]),
        # Only the first problem is reported by the TLS library; the others must not be lost.
        (Leaf(names=("b.ch",), start=-90, end=-1), 62, ["web.tls.expired", "web.tls.wrong_name"]),
        (Leaf(start=-90, end=-1), 18, ["web.tls.expired", "web.tls.untrusted"]),
        (
            Leaf(names=("b.ch",), start=-90, end=-1),
            18,
            ["web.tls.expired", "web.tls.wrong_name", "web.tls.untrusted"],
        ),
        # "Expired" but this certificate is not: it is the intermediate one.
        (Leaf(), 10, ["web.tls.untrusted"]),
        # A second server behind the same name showed another certificate.
        (Leaf(), 62, ["web.tls.wrong_name"]),
    ],
)
def test_every_problem_of_a_certificate_is_reported(
    leaf: Leaf, code: int, expected: list[str]
) -> None:
    assert ids(tls(leaf, code)) == expected


@pytest.mark.parametrize(
    ("start", "end", "soon"),
    [
        (-70, 20, True),
        (-68, 22, False),
        (-29, 16, False),  # 45 days in total: renewed with about 15 days left
        (-32, 13, False),
        (-35, 10, True),
        (-4, 2, False),  # 6 days in total
        (-5, 1, True),
    ],
)
def test_expiry_warning_depends_on_the_lifetime(start: int, end: int, soon: bool) -> None:
    findings = tls(Leaf(start=start, end=end))
    assert ids(findings) == (["web.tls.expires_soon"] if soon else [])


def test_the_expiry_date_is_in_the_evidence() -> None:
    leaf = Leaf(start=-80, end=10)
    (finding,) = tls(leaf)
    assert finding.severity is Severity.MEDIUM
    assert finding.evidence["expires_on"] == leaf.certificate.not_valid_after_utc.date().isoformat()


@pytest.mark.parametrize(
    ("version", "old"),
    [("TLSv1", True), ("TLSv1.1", True), ("TLSv1.2", False), ("TLSv1.3", False)],
)
def test_old_protocol(version: str, old: bool) -> None:
    assert ids(tls(Leaf(), version=version)) == (["web.tls.old_protocol"] if old else [])


def test_an_unreadable_certificate_is_not_a_clean_result() -> None:
    with pytest.raises(TlsError, match="certificate"):
        tls_seen(TlsObservation("TLSv1.3", b"nonsense", None))


@pytest.mark.parametrize(
    ("code", "expected"),
    [(10, "web.tls.untrusted"), (18, "web.tls.untrusted"), (62, "web.tls.wrong_name")],
)
def test_an_unreadable_certificate_keeps_the_known_problem(code: int, expected: str) -> None:
    seen = TlsObservation("TLSv1.3", b"nonsense", TlsFailure(code, "reason"))
    assert ids(tls_seen(seen)) == [expected]


def test_an_unreachable_site_is_an_error() -> None:
    with pytest.raises(TlsError):
        web.check_tls(HOST, CheckContext(FakeResolver(), FakeHttp(), FakeTls()))


# --- HSTS ---------------------------------------------------------------------------------------


def page(status: int = 200, text: str = "", /, **headers: str | tuple[str, ...]) -> HttpResponse:
    values = {
        name.replace("_", "-"): (value,) if isinstance(value, str) else value
        for name, value in headers.items()
    }
    return HttpResponse(status, text, values)


def context(pages: dict[str, HttpResponse | HttpError], *sites: str) -> CheckContext:
    return CheckContext(FakeResolver(), FakeHttp(pages), FakeTls(), frozenset((HOST, *sites)))


def hsts(*values: str, status: int = 200) -> list[str]:
    response = HttpResponse(status, "", {"strict-transport-security": values} if values else {})
    return ids(web.check_hsts(HOST, context({URL: response})))


@pytest.mark.parametrize(
    "value",
    [
        "max-age=31536000",
        "max-age=15552000",
        'MAX-AGE="31536000" ; includeSubDomains; preload',
        "includeSubDomains;max-age = 31536000;",
        "max-age=" + "9" * 5000,
    ],
)
def test_hsts_present(value: str) -> None:
    assert hsts(value) == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "max-age",
        "max-age=0",  # tells browsers to forget the rule
        "max-age=-1",
        "max-age=1e9",
        "includeSubDomains",
        "max-age=31536000; max-age=31536000",
        "max-age=31536000, max-age=31536000",
    ],
)
def test_hsts_that_browsers_ignore_counts_as_missing(value: str) -> None:
    assert hsts(value) == ["web.hsts.missing"]


def test_hsts_missing() -> None:
    assert hsts() == ["web.hsts.missing"]


def test_hsts_short() -> None:
    (finding,) = web.check_hsts(
        HOST, context({URL: page(strict_transport_security="max-age=15551999")})
    )
    assert finding.check_id == "web.hsts.short"
    assert finding.evidence == {"max_age": 15551999}


def test_only_the_first_hsts_header_counts() -> None:
    assert hsts("max-age=60", "max-age=31536000") == ["web.hsts.short"]


def test_hsts_is_read_from_a_redirect() -> None:
    assert hsts("max-age=31536000", status=301) == []
    assert hsts(status=301) == ["web.hsts.missing"]


@pytest.mark.parametrize("status", [403, 404, 500, 503])
def test_an_error_page_says_nothing_about_the_site(status: int) -> None:
    pages: dict[str, HttpResponse | HttpError] = {URL: page(status)}
    for check in (web.check_hsts, web.check_headers):
        with pytest.raises(HttpError, match=str(status)):
            check(HOST, context(pages))


# --- page headers -------------------------------------------------------------------------------

GOOD: dict[str, str | tuple[str, ...]] = {
    "content_security_policy": "default-src 'self'; frame-ancestors 'none'",
    "x_content_type_options": "nosniff",
    "referrer_policy": "strict-origin-when-cross-origin",
}


def headers(text: str = "", **changes: str | tuple[str, ...]) -> list[str]:
    return ids(web.check_headers(HOST, context({URL: page(200, text, **{**GOOD, **changes})})))


def test_a_page_with_every_header_has_no_finding() -> None:
    assert headers() == []


def test_a_page_without_headers_has_every_finding() -> None:
    assert ids(web.check_headers(HOST, context({URL: page()}))) == [
        "web.headers.csp",
        "web.headers.framing",
        "web.headers.nosniff",
        "web.headers.referrer_policy",
    ]


@pytest.mark.parametrize(
    ("policy", "restricts"),
    [
        ("default-src 'self'", True),
        ("SCRIPT-SRC 'self'", True),
        ("upgrade-insecure-requests, script-src 'self'", True),
        (("upgrade-insecure-requests", "default-src 'self'"), True),
        ("upgrade-insecure-requests", False),
        ("img-src 'self'", False),
        ("", False),
        (" ; , ;", False),
    ],
)
def test_csp_must_restrict_scripts(policy: str | tuple[str, ...], restricts: bool) -> None:
    found = headers(content_security_policy=policy, x_frame_options="DENY")
    assert found == ([] if restricts else ["web.headers.csp"])


def test_a_report_only_policy_does_not_protect() -> None:
    response = page(content_security_policy_report_only="default-src 'self'")
    assert "web.headers.csp" in ids(web.check_headers(HOST, context({URL: response})))


@pytest.mark.parametrize(
    ("text", "found"),
    [
        (
            '<META content="default-src &#39;self&#39;" HTTP-EQUIV="Content-Security-Policy">',
            [],
        ),
        (
            '<!-- <meta http-equiv="content-security-policy" content="default-src *"> -->',
            ["web.headers.csp"],
        ),
        (
            '<script>\'<meta http-equiv="content-security-policy" content="default-src *">\'',
            ["web.headers.csp"],
        ),
        ("<meta http-equiv='content-security-policy'>", ["web.headers.csp"]),
        ("<meta http-equiv content>", ["web.headers.csp"]),
        (
            # Browsers keep the first of two attributes with the same name.
            "<meta http-equiv=x http-equiv=content-security-policy content='default-src *'>",
            ["web.headers.csp"],
        ),
    ],
)
def test_csp_in_the_page(text: str, found: list[str]) -> None:
    assert headers(text, content_security_policy=(), x_frame_options="DENY") == found


@pytest.mark.parametrize("junk", ["<![x]>", "<![ >", "<![if IE]>", "<![endif]-->", "<![CDATA[>"])
def test_malformed_sections_are_skipped_like_browsers_do(junk: str) -> None:
    text = junk + "<meta http-equiv=content-security-policy content='default-src *'>"
    assert headers(text, content_security_policy=(), x_frame_options="DENY") == []


def test_frame_ancestors_has_no_effect_in_the_page() -> None:
    policy = "default-src *; frame-ancestors 'none'"
    text = f'<meta http-equiv=content-security-policy content="{policy}">'
    assert headers(text, content_security_policy=()) == ["web.headers.framing"]


@pytest.mark.parametrize(
    ("policy", "option", "protected"),
    [
        ("", "DENY", True),
        ("", "sameorigin", True),
        ("", ("SAMEORIGIN", "SAMEORIGIN"), True),
        ("", "SAMEORIGIN, SAMEORIGIN", True),
        ("", "ALLOW-FROM https://b.ch", False),
        ("", "ALLOWALL", False),
        ("; frame-ancestors 'self' https://b.ch", (), True),
        ("; frame-ancestors", (), True),
        ("; frame-ancestors *", (), False),
        ("; frame-ancestors https:", (), False),
        ("; frame-ancestors 'self' https://*", (), False),
        ("; frame-ancestors *", "DENY", False),  # frame-ancestors replaces X-Frame-Options
        ("; frame-ancestors *, frame-ancestors 'none'", (), True),
        ("; frame-ancestors 'none'; frame-ancestors *", (), True),  # the first one counts
    ],
)
def test_framing(policy: str, option: str | tuple[str, ...], protected: bool) -> None:
    csp = "default-src 'self'" + policy
    found = headers(content_security_policy=csp, x_frame_options=option)
    assert found == ([] if protected else ["web.headers.framing"])


@pytest.mark.parametrize(
    ("value", "found"),
    [
        ("NoSniff", False),
        ("nosniff, nosniff", False),
        ("sniff", True),
        ("x, nosniff", True),
        ((), True),
    ],
)
def test_nosniff(value: str | tuple[str, ...], found: bool) -> None:
    assert headers(x_content_type_options=value) == (["web.headers.nosniff"] if found else [])


@pytest.mark.parametrize(
    ("value", "found"),
    [
        ("no-referrer", False),
        ("unsafe-url, Same-Origin", False),
        ("same-origin, from-the-future", False),
        ("same-origin, unsafe-url", True),
        ("unsafe-url", True),
        ("from-the-future", True),
        ((), True),
    ],
)
def test_referrer_policy(value: str | tuple[str, ...], found: bool) -> None:
    assert headers(referrer_policy=value) == (["web.headers.referrer_policy"] if found else [])


def test_referrer_policy_in_the_page() -> None:
    assert headers("<meta name=Referrer content=no-referrer>", referrer_policy=()) == []


# --- redirects ----------------------------------------------------------------------------------


def to(location: str) -> HttpResponse:
    return page(302, location=location)


@pytest.mark.parametrize("location", ["/fr/", "fr/", "https://a.ch/fr/", "//A.CH:443/fr/"])
def test_follows_redirects_on_the_same_site(location: str) -> None:
    pages: dict[str, HttpResponse | HttpError] = {
        URL: to(location),
        "https://a.ch/fr/": page(**GOOD),
    }
    assert web.check_headers(HOST, context(pages)) == []


def test_the_page_of_another_checked_site_is_reported_by_that_site() -> None:
    pages: dict[str, HttpResponse | HttpError] = {
        URL: to("https://www.a.ch/"),
        "https://www.a.ch/": page(),
    }
    assert web.check_headers(HOST, context(pages, "www.a.ch")) == []


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.ch/",
        "http://a.ch/",
        "https://a.ch:8443/",
        "https://a.ch@evil.ch/",
        "https://user:secret@a.ch/",
        "file:///etc/passwd",
        "https://[broken/",
        "https://a.ch:port/",
    ],
)
def test_never_follows_a_redirect_elsewhere(location: str) -> None:
    class Recorder(FakeHttp):
        def get(self, url: str) -> HttpResponse:
            seen.append(url)
            return to(location)

    seen: list[str] = []
    checked = CheckContext(FakeResolver(), Recorder(), FakeTls(), frozenset({HOST}))
    with pytest.raises(HttpError, match="redirect"):
        web.check_headers(HOST, checked)
    assert seen == [URL]


def test_a_redirect_without_a_destination_is_an_error() -> None:
    with pytest.raises(HttpError, match="redirect"):
        web.check_headers(HOST, context({URL: page(302)}))


def test_three_redirects_are_allowed_but_not_four() -> None:
    chain: dict[str, HttpResponse | HttpError] = {
        URL: to("/1"),
        "https://a.ch/1": to("/2"),
        "https://a.ch/2": to("/3"),
        "https://a.ch/3": page(**GOOD),
    }
    assert web.check_headers(HOST, context(chain)) == []
    chain["https://a.ch/3"] = to("/4")
    chain["https://a.ch/4"] = page(**GOOD)
    with pytest.raises(HttpError, match="too many redirects"):
        web.check_headers(HOST, context(chain))


def test_two_sites_that_redirect_to_each_other_are_not_a_clean_result() -> None:
    pages: dict[str, HttpResponse | HttpError] = {
        URL: to("https://www.a.ch/"),
        "https://www.a.ch/": to(URL),
    }
    with pytest.raises(HttpError, match="too many redirects"):
        web.check_headers(HOST, context(pages, "www.a.ch"))
