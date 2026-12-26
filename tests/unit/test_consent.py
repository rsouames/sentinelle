"""Hard rule 2: nothing outside a valid, signed scope may ever be probed."""

from datetime import date
from pathlib import Path
from typing import Any

import pytest

from sentinelle.config import ConfigError, Organisation
from sentinelle.consent import (
    ALLOWED_PORTS,
    AuthorizedTarget,
    ConsentError,
    ConsentRecord,
    ConsentRegistry,
    ScopeGuard,
    load_consents,
)

# Documentation ranges (192.0.2.0/24 ...) are not "global" for the ipaddress module, so these
# tests use arbitrary public addresses. No socket can be opened: see pytest-socket.
IN_SCOPE = "8.8.8.8"
OUT_OF_SCOPE = "8.8.4.4"
TODAY = date(2027, 1, 15)


def consent_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "2026-001",
        "client_slug": "commune-exemple",
        "client_name": "Commune d'Exemple",
        "signatory": {"name": "Camille Exemple", "role": "Syndic"},
        "signed_on": date(2026, 11, 30),
        "valid_from": date(2026, 12, 1),
        "expires_on": date(2027, 11, 30),
        "scope": {"checks": ["ports"], "ips": [f"{IN_SCOPE}/32"]},
        "document_sha256": "a" * 64,
    }
    return data | overrides


def make_guard(
    *,
    today: date = TODAY,
    consent_ref: str | None = "2026-001",
    org_name: str = "Commune d'Exemple",
    **overrides: Any,
) -> ScopeGuard:
    org = Organisation(
        slug="commune-exemple",
        name=org_name,
        domains=("commune-exemple.ch",),
        contact_email="a@commune-exemple.ch",
        consent_ref=consent_ref,
    )
    registry = ConsentRegistry([ConsentRecord.model_validate(consent_data(**overrides))])
    return ScopeGuard(org, registry, today=lambda: today)


def test_authorizes_an_ip_and_port_in_scope() -> None:
    target = make_guard().authorize(IN_SCOPE, 3389)
    assert (str(target.ip), target.port, target.consent_id) == (IN_SCOPE, 3389, "2026-001")


def test_refuses_an_ip_outside_the_scope() -> None:
    with pytest.raises(ConsentError, match="scope"):
        make_guard().authorize(OUT_OF_SCOPE, 3389)


def test_refuses_an_organisation_without_consent() -> None:
    with pytest.raises(ConsentError, match="no consent"):
        make_guard(consent_ref=None).authorize(IN_SCOPE, 3389)


def test_refuses_a_reference_to_an_unknown_consent() -> None:
    with pytest.raises(ConsentError, match="2099-999"):
        make_guard(consent_ref="2099-999").authorize(IN_SCOPE, 3389)


def test_refuses_a_consent_signed_by_another_client() -> None:
    with pytest.raises(ConsentError, match="Commune d'Exemple"):
        make_guard(org_name="Autre Commune").authorize(IN_SCOPE, 3389)


@pytest.mark.parametrize("today", [date(2026, 12, 1), date(2027, 11, 30)])
def test_first_and_last_day_of_validity_are_included(today: date) -> None:
    assert make_guard(today=today).authorize(IN_SCOPE, 3389)


def test_refuses_an_expired_consent() -> None:
    with pytest.raises(ConsentError, match="expired"):
        make_guard(today=date(2027, 12, 1)).authorize(IN_SCOPE, 3389)


def test_refuses_a_consent_that_is_not_valid_yet() -> None:
    with pytest.raises(ConsentError, match="not valid before"):
        make_guard(today=date(2026, 11, 30)).authorize(IN_SCOPE, 3389)


def test_validity_is_checked_again_on_every_call() -> None:
    # A long run that crosses midnight on the last day must stop.
    days = iter([date(2027, 11, 30), date(2027, 12, 1)])
    guard = make_guard()
    guard._today = lambda: next(days)
    guard.authorize(IN_SCOPE, 3389)
    with pytest.raises(ConsentError, match="expired"):
        guard.authorize(IN_SCOPE, 3389)


def test_refuses_when_the_scope_does_not_include_port_checks() -> None:
    guard = make_guard(scope={"checks": [], "ips": [IN_SCOPE]})
    with pytest.raises(ConsentError, match="ports"):
        guard.authorize(IN_SCOPE, 3389)


@pytest.mark.parametrize("port", [22, 80, 443, 0, -1, 65536])
def test_refuses_ports_that_are_not_on_the_fixed_list(port: int) -> None:
    with pytest.raises(ConsentError, match="port"):
        make_guard().authorize(IN_SCOPE, port)


def test_the_port_list_is_exactly_the_agreed_one() -> None:
    assert {
        21, 23, 102, 445, 502, 1433, 2404, 3306, 3389, 5432, 5900, 8080, 8443, 20000,
    } == ALLOWED_PORTS  # fmt: skip


@pytest.mark.parametrize("host", ["commune-exemple.ch", "8.8.8.8/32", "", "0x08080808"])
def test_refuses_anything_that_is_not_an_ip_literal(host: str) -> None:
    # A host name could start resolving to somebody else's server.
    with pytest.raises(ConsentError, match="IP address"):
        make_guard().authorize(host, 3389)


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.1.1", "::1", "::ffff:10.0.0.5"])
def test_refuses_non_public_addresses_even_when_listed(ip: str) -> None:
    guard = make_guard(scope={"checks": ["ports"], "ips": [ip]})
    with pytest.raises(ConsentError, match="public"):
        guard.authorize(ip, 3389)


def test_allows_private_addresses_for_a_lab_consent() -> None:
    guard = make_guard(scope={"checks": ["ports"], "ips": ["10.0.0.5"], "allow_private": True})
    assert guard.authorize("10.0.0.5", 502)


def test_an_authorized_target_cannot_be_built_by_hand() -> None:
    with pytest.raises(ConsentError, match="ScopeGuard"):
        AuthorizedTarget(IN_SCOPE, 3389, "2026-001")  # type: ignore[arg-type]


@pytest.mark.parametrize("network", ["0.0.0.0/0", "8.8.0.0/16", "2001:4860::/32"])
def test_rejects_scopes_that_are_too_broad_to_be_one_client(network: str) -> None:
    with pytest.raises(ValueError, match="too broad"):
        ConsentRecord.model_validate(consent_data(scope={"checks": ["ports"], "ips": [network]}))


def test_rejects_a_consent_that_expires_before_it_starts() -> None:
    with pytest.raises(ValueError, match="expires_on"):
        ConsentRecord.model_validate(consent_data(expires_on=date(2026, 11, 30)))


def test_rejects_a_consent_valid_before_its_signature() -> None:
    with pytest.raises(ValueError, match="signed_on"):
        ConsentRecord.model_validate(consent_data(signed_on=date(2026, 12, 2)))


CONSENT_YAML = """
id: 2026-001
client_slug: commune-exemple
client_name: Commune d'Exemple
signatory: {name: Camille Exemple, role: Syndic}
signed_on: 2026-11-30
valid_from: 2026-12-01
expires_on: 2027-11-30
scope: {checks: [ports], ips: [8.8.8.8/32]}
document_sha256: "%s"
""" % ("a" * 64)


def test_loads_consents_from_a_directory(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(CONSENT_YAML, encoding="utf-8")
    record = load_consents(tmp_path).get("2026-001")
    assert record is not None
    assert record.signatory.role == "Syndic"


def test_a_missing_directory_means_no_consent(tmp_path: Path) -> None:
    assert load_consents(tmp_path / "absent").get("2026-001") is None


def test_rejects_two_records_with_the_same_id(tmp_path: Path) -> None:
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(CONSENT_YAML, encoding="utf-8")
    with pytest.raises(ConfigError, match="2026-001"):
        load_consents(tmp_path)


def test_an_invalid_record_is_an_error_naming_the_file(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("id: 2026-001\n", encoding="utf-8")
    with pytest.raises(ConfigError, match=r"bad\.yaml"):
        load_consents(tmp_path)


def test_an_approved_target_cannot_be_changed_afterwards() -> None:
    target = make_guard().authorize(IN_SCOPE, 3389)
    with pytest.raises(ConsentError, match="changed"):
        target.port = 22
    with pytest.raises(ConsentError, match="changed"):
        del target.ip
    assert (str(target.ip), target.port) == (IN_SCOPE, 3389)


def test_refuses_a_consent_given_for_another_organisation_with_the_same_name() -> None:
    with pytest.raises(ConsentError, match="autre-commune"):
        make_guard(client_slug="autre-commune").authorize(IN_SCOPE, 3389)


def test_rejects_a_consent_longer_than_two_years() -> None:
    assert ConsentRecord.model_validate(consent_data(expires_on=date(2028, 12, 1)))
    with pytest.raises(ValueError, match="two years"):
        ConsentRecord.model_validate(consent_data(expires_on=date(2028, 12, 2)))


@pytest.mark.parametrize(
    "digest", ["0" * 64, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
)
def test_rejects_the_hash_of_no_document(digest: str) -> None:
    with pytest.raises(ValueError, match="placeholder"):
        ConsentRecord.model_validate(consent_data(document_sha256=digest))


def test_rejects_a_scope_with_too_many_networks() -> None:
    def scope(count: int) -> dict[str, Any]:
        return {"checks": ["ports"], "ips": [f"8.8.{i}.0/24" for i in range(count)]}

    assert ConsentRecord.model_validate(consent_data(scope=scope(16)))
    with pytest.raises(ValueError, match="16"):
        ConsentRecord.model_validate(consent_data(scope=scope(17)))


@pytest.mark.parametrize("ip", ["64:ff9b::a00:5", "2002:a00:5::1", "::10.0.0.5", "fec0::1"])
def test_refuses_ipv6_addresses_that_embed_or_hide_a_private_one(ip: str) -> None:
    guard = make_guard(scope={"checks": ["ports"], "ips": [ip]})
    with pytest.raises(ConsentError, match="public"):
        guard.authorize(ip, 3389)
