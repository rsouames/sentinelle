"""Runs the passive checks for one organisation."""

import logging
import traceback
from collections.abc import Callable
from dataclasses import replace

from sentinelle.checks import email, web
from sentinelle.checks.context import CheckContext
from sentinelle.checks.dnssec import check_dnssec
from sentinelle.config import Organisation
from sentinelle.models import CheckOutcome, Finding
from sentinelle.net.dns import DeadlineResolver, DnsError
from sentinelle.net.http import HttpError
from sentinelle.net.tls import TlsError
from sentinelle.text import printable

logger = logging.getLogger(__name__)

_DNS_SECONDS_PER_CHECK = 60.0

type Check = Callable[[str, CheckContext], list[Finding]]

# Each name is the prefix of the ids of the findings that the check can produce.
DOMAIN_CHECKS: dict[str, Check] = {
    "email.mx": email.check_mx,
    "email.spf": email.check_spf,
    "email.dmarc": email.check_dmarc,
    "email.dkim": email.check_dkim,
    "email.mta_sts": email.check_mta_sts,
    "email.tls_rpt": email.check_tls_rpt,
    "dns.dnssec": check_dnssec,
}
HOST_CHECKS: dict[str, Check] = {
    "web.tls": web.check_tls,
    "web.hsts": web.check_hsts,
    "web.headers": web.check_headers,
}


def run_passive_checks(organisation: Organisation, context: CheckContext) -> list[CheckOutcome]:
    """Run every passive check. Never raises: a check that cannot run is an ``error`` outcome."""
    outcomes = [
        outcome
        for domain in organisation.domains
        for outcome in _run_domain_checks(domain, context)
    ]
    sites = _websites(organisation, context)
    context = replace(context, sites=frozenset(sites))
    for host, problem in sites.items():
        for name, check in HOST_CHECKS.items():
            outcomes.append(
                _run_one(name, check, host, context)
                if problem is None
                else CheckOutcome.failed(name, host, problem)
            )
    return outcomes


def _websites(organisation: Organisation, context: CheckContext) -> dict[str, str | None]:
    """Websites to check, each with the DNS problem that prevents it, if any.

    Without a list from the operator, a name that has no address is simply not a website.
    """
    if organisation.web_hosts:
        return dict.fromkeys(organisation.web_hosts)
    sites: dict[str, str | None] = {}
    for domain in organisation.domains:
        names = [domain] if domain.startswith("www.") else [domain, f"www.{domain}"]
        for name in names:
            try:
                if context.resolver.has_address(name):
                    sites[name] = None
            except DnsError as exc:
                sites[name] = str(exc)
    return sites


def _run_domain_checks(domain: str, context: CheckContext) -> list[CheckOutcome]:
    try:
        problem = None if context.resolver.exists(domain) else f"{domain} does not exist in the DNS"
    except DnsError as exc:
        problem = str(exc)
    if problem is not None:
        return [CheckOutcome.failed(name, domain, problem) for name in DOMAIN_CHECKS]
    return [_run_one(name, check, domain, context) for name, check in DOMAIN_CHECKS.items()]


def _run_one(name: str, check: Check, target: str, context: CheckContext) -> CheckOutcome:
    context = replace(context, resolver=DeadlineResolver(context.resolver, _DNS_SECONDS_PER_CHECK))
    try:
        return CheckOutcome.completed(name, target, check(target, context))
    except (DnsError, HttpError, TlsError) as exc:
        return CheckOutcome.failed(name, target, str(exc))
    except Exception as exc:  # unattended run: one bug must not hide the other results
        details = printable(traceback.format_exc(), keep_newlines=True)
        logger.error("check %s crashed on %s\n%s", name, target, details)
        return CheckOutcome.failed(name, target, f"internal error: {type(exc).__name__}: {exc}")
