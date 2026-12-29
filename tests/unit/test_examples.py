"""The example files are documentation: they must stay valid."""

from datetime import date
from pathlib import Path

from sentinelle.config import load_organisations
from sentinelle.consent import ScopeGuard, load_consents
from sentinelle.report import load_sender

EXAMPLES = Path(__file__).parents[2] / "examples"


def test_the_example_configuration_is_consistent() -> None:
    organisations = load_organisations(EXAMPLES / "orgs.yaml")
    consents = load_consents(EXAMPLES / "consents")
    with_consent = [org for org in organisations if org.consent_ref]
    assert with_consent
    for org in with_consent:
        record = ScopeGuard(org, consents, today=lambda: date(2027, 1, 15)).require_consent()
        assert all(any(ip in network for network in record.scope.ips) for ip in org.ips)


def test_the_example_sender_is_valid() -> None:
    assert load_sender(EXAMPLES / "report.yaml").name
