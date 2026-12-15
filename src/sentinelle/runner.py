"""Runs the passive checks for one organisation."""

import logging
from collections.abc import Callable

from sentinelle.checks import email
from sentinelle.checks.context import CheckContext
from sentinelle.checks.dnssec import check_dnssec
from sentinelle.config import Organisation
from sentinelle.models import CheckOutcome, Finding
from sentinelle.net.dns import DnsError
from sentinelle.net.http import HttpError

logger = logging.getLogger(__name__)

type DomainCheck = Callable[[str, CheckContext], list[Finding]]

# Each name is the prefix of the ids of the findings that the check can produce.
DOMAIN_CHECKS: dict[str, DomainCheck] = {
    "email.mx": email.check_mx,
    "email.spf": email.check_spf,
    "email.dmarc": email.check_dmarc,
    "email.dkim": email.check_dkim,
    "email.mta_sts": email.check_mta_sts,
    "email.tls_rpt": email.check_tls_rpt,
    "dns.dnssec": check_dnssec,
}


def run_passive_checks(organisation: Organisation, context: CheckContext) -> list[CheckOutcome]:
    """Run every passive check. Never raises: a check that cannot run is an ``error`` outcome."""
    return [
        outcome
        for domain in organisation.domains
        for outcome in _run_domain_checks(domain, context)
    ]


def _run_domain_checks(domain: str, context: CheckContext) -> list[CheckOutcome]:
    try:
        problem = None if context.resolver.exists(domain) else f"{domain} does not exist in the DNS"
    except DnsError as exc:
        problem = str(exc)
    if problem is not None:
        return [CheckOutcome.failed(name, domain, problem) for name in DOMAIN_CHECKS]
    return [_run_one(name, check, domain, context) for name, check in DOMAIN_CHECKS.items()]


def _run_one(name: str, check: DomainCheck, domain: str, context: CheckContext) -> CheckOutcome:
    try:
        return CheckOutcome.completed(name, domain, check(domain, context))
    except (DnsError, HttpError) as exc:
        return CheckOutcome.failed(name, domain, str(exc))
    except Exception as exc:  # unattended run: one bug must not hide the other results
        logger.exception("check %s crashed on %s", name, domain)
        return CheckOutcome.failed(name, domain, f"internal error: {type(exc).__name__}: {exc}")
