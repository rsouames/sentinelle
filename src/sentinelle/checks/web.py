"""Website checks: certificate, TLS version, HSTS and the security headers of the front page."""

from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

from sentinelle.catalog import make_finding
from sentinelle.checks import headers
from sentinelle.checks.certificate import read_certificate
from sentinelle.checks.context import CheckContext
from sentinelle.models import Finding
from sentinelle.net.http import HttpError, HttpResponse
from sentinelle.net.tls import TlsError

_CURRENT_VERSIONS = ("TLSv1.2", "TLSv1.3")
_EXPIRY_WARNING = timedelta(days=21)
_HSTS_MIN_SECONDS = 180 * 24 * 3600
_MAX_REDIRECTS = 3
_REDIRECTS = (301, 302, 303, 307, 308)
_CODE_EXPIRED = 10  # X509_V_ERR_CERT_HAS_EXPIRED, for any certificate of the chain
_CODE_WRONG_NAME = 62  # X509_V_ERR_HOSTNAME_MISMATCH


def check_tls(host: str, context: CheckContext) -> list[Finding]:
    seen = context.tls.probe(host)
    code = None if seen.failure is None else seen.failure.code
    try:
        certificate = read_certificate(seen.certificate)
    except ValueError as exc:
        if code is None:
            raise TlsError(f"{host}: {exc}") from exc
        certificate = None
    findings = []
    expired = False
    if certificate is not None:
        left = certificate.not_after - datetime.now(UTC)
        lifetime = certificate.not_after - certificate.not_before
        expired = left < timedelta(0)
        expires_on = certificate.not_after.date().isoformat()
        if expired:
            findings.append(make_finding("web.tls.expired", host, expires_on=expires_on))
        # Short-lived certificates are renewed late, so 21 days would be a false alarm for them.
        elif left < min(_EXPIRY_WARNING, lifetime / 4):
            findings.append(
                make_finding(
                    "web.tls.expires_soon", host, expires_on=expires_on, days_left=left.days
                )
            )
    if seen.failure is not None:
        names = () if certificate is None else certificate.names
        covered = certificate is None or certificate.covers(host)
        if code == _CODE_WRONG_NAME or not covered:
            findings.append(make_finding("web.tls.wrong_name", host, names=names))
        if code != _CODE_WRONG_NAME and not (code == _CODE_EXPIRED and expired):
            findings.append(make_finding("web.tls.untrusted", host, reason=seen.failure.reason))
    if seen.version not in _CURRENT_VERSIONS:
        findings.append(make_finding("web.tls.old_protocol", host, version=seen.version))
    return findings


def check_hsts(host: str, context: CheckContext) -> list[Finding]:
    """Read from the first response: browsers obey this header even on a redirect."""
    response = _get(f"https://{host}/", context)
    max_age = headers.hsts_max_age(response.headers.get("strict-transport-security", ()))
    if max_age == 0:
        return [make_finding("web.hsts.missing", host)]
    if max_age < _HSTS_MIN_SECONDS:
        return [make_finding("web.hsts.short", host, max_age=max_age)]
    return []


def check_headers(host: str, context: CheckContext) -> list[Finding]:
    url = f"https://{host}/"
    response = _get(url, context)
    for _ in range(_MAX_REDIRECTS):
        if response.status not in _REDIRECTS:
            break
        url = _redirect_target(url, response, context)
        response = _get(url, context)
    if response.status in _REDIRECTS:
        raise HttpError(f"{host}: too many redirects")
    if urlsplit(url).hostname != host:
        return []  # the page of another checked site, which reports it

    def sent(name: str) -> tuple[str, ...]:
        return response.headers.get(name, ())

    policies = headers.parse_csp(sent("content-security-policy"))
    in_page = headers.meta_contents(response.text, "http-equiv", "content-security-policy")
    referrer = sent("referrer-policy") + headers.meta_contents(response.text, "name", "referrer")
    findings = []
    if not headers.restricts_scripts(policies + headers.parse_csp(in_page)):
        findings.append(make_finding("web.headers.csp", host))
    # frame-ancestors has no effect inside the page, so only the header counts here.
    if not headers.limits_framing(policies, sent("x-frame-options")):
        findings.append(make_finding("web.headers.framing", host))
    if not headers.is_nosniff(sent("x-content-type-options")):
        findings.append(make_finding("web.headers.nosniff", host))
    if not headers.limits_referrer(referrer):
        findings.append(make_finding("web.headers.referrer_policy", host))
    return findings


def _get(url: str, context: CheckContext) -> HttpResponse:
    """Fetch a page or a redirect. An error page does not show the headers of the real site."""
    response = context.http.get(url)
    if not (200 <= response.status < 300 or response.status in _REDIRECTS):
        raise HttpError(f"{url}: HTTP status {response.status}")
    return response


def _redirect_target(url: str, response: HttpResponse, context: CheckContext) -> str:
    """Destination of a redirect, if it is an HTTPS page of a checked site."""
    location = "".join(response.headers.get("location", ())[:1])
    if not location:
        raise HttpError(f"{url}: redirect without destination")
    try:
        target = urlsplit(urljoin(url, location))
        port = target.port
    except ValueError as exc:
        raise HttpError(f"{url}: invalid redirect: {exc}") from exc
    allowed = target.scheme == "https" and port in (None, 443) and "@" not in target.netloc
    if not allowed or target.hostname not in context.sites:
        raise HttpError(f"{url}: redirect to {location[:200]}, which is not a checked site")
    query = f"?{target.query}" if target.query else ""
    return f"https://{target.hostname}{target.path or '/'}{query}"
