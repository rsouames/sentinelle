"""Email checks: MX, SPF, DMARC, DKIM, MTA-STS and TLS-RPT.

Each check returns its findings. Network errors are propagated: the runner records them as "could
not be checked", never as a finding.
"""

import re
from typing import Any

from sentinelle.catalog import make_finding
from sentinelle.checks.context import CheckContext
from sentinelle.checks.dkim import DkimKey as DkimKey
from sentinelle.checks.dkim import parse_dkim_key
from sentinelle.checks.dmarc import POLICIES, DmarcSyntaxError, is_dmarc, parse_dmarc
from sentinelle.checks.mta_sts import parse_mta_sts_policy
from sentinelle.checks.spf import MAX_LOOKUPS, SpfSyntaxError, evaluate_spf, is_spf, parse_spf
from sentinelle.models import Finding, Severity
from sentinelle.net.http import HttpCertificateError

# Selectors cannot be enumerated through the DNS, so these are only the usual ones.
DKIM_SELECTORS = (
    "default", "dkim", "mail", "smtp", "selector1", "selector2", "google", "k1", "k2", "k3",
    "s1", "s2",
)  # fmt: skip


def check_mx(domain: str, context: CheckContext) -> list[Finding]:
    if context.resolver.mx(domain):
        return []
    return [make_finding("email.mx.none", domain)]


def check_spf(domain: str, context: CheckContext) -> list[Finding]:
    records = [text for text in context.resolver.txt(domain) if is_spf(text)]
    if not records:
        return [make_finding("email.spf.missing", domain)]
    if len(records) > 1:
        return [make_finding("email.spf.multiple", domain, records=records)]
    (text,) = records
    try:
        record = parse_spf(text)
    except SpfSyntaxError as exc:
        return [make_finding("email.spf.syntax", domain, record=text, error=str(exc))]

    evaluation = evaluate_spf(record, context.resolver.txt)
    findings = []
    if evaluation.problems:
        findings.append(
            make_finding(
                "email.spf.broken_include", domain, record=text, names=list(evaluation.problems)
            )
        )
    if evaluation.lookups > MAX_LOOKUPS:
        findings.append(
            make_finding(
                "email.spf.too_many_lookups", domain, record=text, lookups=evaluation.lookups
            )
        )
    if evaluation.too_permissive:
        findings.append(
            make_finding(
                "email.spf.too_permissive",
                domain,
                record=text,
                terms=list(evaluation.too_permissive),
            )
        )
    match evaluation.all_qualifier:
        case "+":
            findings.append(make_finding("email.spf.all_pass", domain, record=text))
        case "~":
            findings.append(make_finding("email.spf.softfail", domain, record=text))
        case "?" | None:
            findings.append(make_finding("email.spf.all_weak", domain, record=text))
    if any(mechanism.name == "ptr" for mechanism in record.mechanisms):
        findings.append(make_finding("email.spf.ptr", domain, record=text))
    return findings


def check_dmarc(domain: str, context: CheckContext) -> list[Finding]:
    name, records = _find_dmarc(domain, context)
    if not records:
        return [make_finding("email.dmarc.missing", domain)]
    if len(records) > 1:
        return [make_finding("email.dmarc.invalid", domain, name=name, records=records)]
    (text,) = records
    try:
        record = parse_dmarc(text)
    except DmarcSyntaxError as exc:
        return [
            make_finding("email.dmarc.invalid", domain, name=name, records=records, error=str(exc))
        ]

    inherited = name != domain
    policy = record.subdomain_policy if inherited else record.policy
    evidence: dict[str, Any] = {"name": name, "record": text}
    findings = []
    if policy == "none":
        findings.append(make_finding("email.dmarc.policy_none", domain, **evidence))
    elif policy == "quarantine":
        findings.append(make_finding("email.dmarc.policy_quarantine", domain, **evidence))
    if not inherited and POLICIES.index(record.subdomain_policy) < POLICIES.index(record.policy):
        findings.append(make_finding("email.dmarc.sp_weaker", domain, **evidence))
    if record.pct < 100:
        findings.append(make_finding("email.dmarc.pct_partial", domain, **evidence))
    if not record.rua:
        findings.append(make_finding("email.dmarc.no_rua", domain, **evidence))
    return findings


def _find_dmarc(domain: str, context: CheckContext) -> tuple[str, list[str]]:
    """Look for a DMARC record on the domain, then on its parents (but not on the TLD)."""
    name = domain
    while "." in name:
        records = [text for text in context.resolver.txt(f"_dmarc.{name}") if is_dmarc(text)]
        if records:
            return name, records
        name = name.partition(".")[2]
    return domain, []


def check_dkim(domain: str, context: CheckContext) -> list[Finding]:
    if not context.resolver.mx(domain):
        return []
    findings = []
    found = False
    for selector in DKIM_SELECTORS:
        name = f"{selector}._domainkey.{domain}"
        for text in context.resolver.txt(name):
            key = parse_dkim_key(text)
            if key is None:
                continue
            found = True
            if key.algorithm == "rsa" and key.bits < 2048:
                severity = Severity.HIGH if key.bits < 1024 else Severity.MEDIUM
                findings.append(
                    make_finding("email.dkim.weak_key", name, severity=severity, bits=key.bits)
                )
    if not found:
        return [make_finding("email.dkim.not_found", domain, selectors=list(DKIM_SELECTORS))]
    return findings


def check_mta_sts(domain: str, context: CheckContext) -> list[Finding]:
    mail_hosts = context.resolver.mx(domain)
    if not mail_hosts:
        return []
    records = [
        text
        for text in context.resolver.txt(f"_mta-sts.{domain}")
        if re.match(r"v=STSv1\s*(;|$)", text)
    ]
    if not records:
        return [make_finding("email.mta_sts.missing", domain)]

    def invalid(reason: str) -> list[Finding]:
        return [make_finding("email.mta_sts.invalid", domain, reason=reason)]

    if len(records) > 1:
        return invalid("several _mta-sts records")
    host = f"mta-sts.{domain}"
    if not context.resolver.has_address(host):
        return invalid(f"{host} does not resolve")
    try:
        response = context.http.get(f"https://{host}/.well-known/mta-sts.txt")
    except HttpCertificateError as exc:
        return invalid(str(exc))
    if response.status != 200:  # redirects must not be followed (RFC 8461, section 3.3)
        return invalid(f"HTTP status {response.status}")
    try:
        policy = parse_mta_sts_policy(response.text)
    except ValueError as exc:
        return invalid(str(exc))
    if policy.mode == "none":
        return [make_finding("email.mta_sts.missing", domain, mode="none")]
    uncovered = [mail_host for mail_host in mail_hosts if not policy.covers(mail_host)]
    if uncovered:
        return invalid(f"mail hosts not listed in the policy: {', '.join(uncovered)}")
    if policy.mode == "testing":
        return [make_finding("email.mta_sts.testing", domain)]
    return []


def check_tls_rpt(domain: str, context: CheckContext) -> list[Finding]:
    if not context.resolver.mx(domain):
        return []
    records = context.resolver.txt(f"_smtp._tls.{domain}")
    if any(re.match(r"v=TLSRPTv1\s*;", text) for text in records):
        return []
    return [make_finding("email.tls_rpt.missing", domain)]
