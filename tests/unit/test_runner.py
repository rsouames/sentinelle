import logging

import pytest

from sentinelle import runner
from sentinelle.catalog import CATALOG
from sentinelle.checks.context import CheckContext
from sentinelle.config import Organisation
from sentinelle.models import CheckOutcome, Finding, OutcomeStatus
from sentinelle.net.http import HttpResponse
from sentinelle.runner import DOMAIN_CHECKS, HOST_CHECKS, run_passive_checks
from tests.fakes import FakeHttp, FakeResolver, FakeTls


def org(*domains: str, web_hosts: tuple[str, ...] = ()) -> Organisation:
    return Organisation(
        slug="x", name="X", domains=domains, web_hosts=web_hosts, contact_email="a@example.ch"
    )


def run(organisation: Organisation, resolver: FakeResolver) -> list[CheckOutcome]:
    return run_passive_checks(organisation, CheckContext(resolver, FakeHttp(), FakeTls()))


def test_runs_every_check_on_every_domain() -> None:
    outcomes = run(org("a.ch", "b.ch"), FakeResolver())
    assert [(o.check, o.target) for o in outcomes] == [
        (name, domain) for domain in ("a.ch", "b.ch") for name in DOMAIN_CHECKS
    ]


def test_check_names_prefix_the_ids_of_their_findings() -> None:
    # The diff uses this to know which check must succeed before a finding counts as fixed.
    names = [*DOMAIN_CHECKS, *HOST_CHECKS]
    for check_id in CATALOG:
        assert sum(check_id.startswith(f"{name}.") for name in names) == 1, check_id


def test_a_dns_failure_only_affects_the_check_that_hit_it() -> None:
    outcomes = {o.check: o for o in run(org("a.ch"), FakeResolver(failing=["_dmarc.a.ch"]))}
    assert outcomes["email.dmarc"].status is OutcomeStatus.ERROR
    assert outcomes["email.dmarc"].error == "_dmarc.a.ch: timeout"
    assert outcomes["email.spf"].status is OutcomeStatus.FINDINGS


def test_a_bug_in_one_check_does_not_stop_the_run(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def buggy(domain: str, context: CheckContext) -> list[Finding]:
        raise RuntimeError("boom")

    monkeypatch.setitem(runner.DOMAIN_CHECKS, "email.mx", buggy)
    with caplog.at_level(logging.ERROR):
        outcomes = run(org("a.ch"), FakeResolver())
    assert outcomes[0].status is OutcomeStatus.ERROR
    assert outcomes[0].error == "internal error: RuntimeError: boom"
    assert "boom" in caplog.text
    assert outcomes[1].status is OutcomeStatus.FINDINGS


def test_a_domain_that_does_not_exist_is_an_error_not_a_list_of_findings() -> None:
    outcomes = run(org("typo.ch"), FakeResolver(missing=["typo.ch"]))
    assert len(outcomes) == len(DOMAIN_CHECKS)  # and no website to check
    assert {o.status for o in outcomes} == {OutcomeStatus.ERROR}
    assert {o.error for o in outcomes} == {"typo.ch does not exist in the DNS"}


def test_an_unreachable_dns_marks_every_check_as_failed() -> None:
    outcomes = run(org("a.ch"), FakeResolver(failing=["a.ch"]))
    assert {o.status for o in outcomes} == {OutcomeStatus.ERROR}


def test_slow_dns_cannot_hold_one_check_for_long(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]

    class SlowResolver(FakeResolver):
        def txt(self, name: str) -> list[str]:
            now[0] += 9
            return ["v=spf1 " + " ".join(f"include:{i}.{name}" for i in range(9))]

    monkeypatch.setattr("time.monotonic", lambda: now[0])
    outcomes = {o.check: o for o in run(org("a.ch"), SlowResolver())}
    assert outcomes["email.spf"].status is OutcomeStatus.ERROR
    assert "too long" in str(outcomes["email.spf"].error)
    # Each check gets its own time: the next ones still run.
    assert outcomes["email.dmarc"].status is OutcomeStatus.FINDINGS


def test_control_characters_never_reach_the_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def buggy(domain: str, context: CheckContext) -> list[Finding]:
        raise RuntimeError("\x1b[2Kboom")

    monkeypatch.setitem(runner.DOMAIN_CHECKS, "email.mx", buggy)
    run(org("a.ch"), FakeResolver())
    assert "boom" in caplog.text
    assert "\x1b" not in caplog.text


def checked_sites(organisation: Organisation, resolver: FakeResolver) -> list[str]:
    outcomes = [o for o in run(organisation, resolver) if o.check in HOST_CHECKS]
    sites = list(dict.fromkeys(o.target for o in outcomes))
    assert [(o.check, o.target) for o in outcomes] == [
        (name, site) for site in sites for name in HOST_CHECKS
    ]
    return sites


def test_the_listed_websites_are_checked_even_without_address() -> None:
    # The operator says they exist: "not checked" is more useful than silence.
    organisation = org("a.ch", web_hosts=("shop.a.ch", "SHOP.a.ch", "b.ch"))
    assert checked_sites(organisation, FakeResolver(addresses=["a.ch"])) == ["shop.a.ch", "b.ch"]


def test_without_a_list_the_domain_and_its_www_name_are_checked_if_they_exist() -> None:
    organisation = org("a.ch", "www.a.ch", "mail-only.ch")
    resolver = FakeResolver(addresses=["a.ch", "www.a.ch", "www.www.a.ch"])
    assert checked_sites(organisation, resolver) == ["a.ch", "www.a.ch"]


def test_a_dns_failure_does_not_hide_a_website() -> None:
    outcomes = run(org("a.ch"), FakeResolver(failing=["www.a.ch"]))
    web = [o for o in outcomes if o.check in HOST_CHECKS]
    assert [(o.target, o.error) for o in web] == [("www.a.ch", "www.a.ch: timeout")] * 3


def test_an_unreachable_website_is_not_a_clean_result() -> None:
    outcomes = run(org("a.ch"), FakeResolver(addresses=["a.ch"]))
    web = [o for o in outcomes if o.check in HOST_CHECKS]
    assert [o.status for o in web] == [OutcomeStatus.ERROR] * 3
    assert {o.error for o in web} == {"a.ch: unreachable", "https://a.ch/: unreachable"}


def test_a_site_may_redirect_to_another_checked_site() -> None:
    pages = {
        "https://a.ch/": HttpResponse(301, "", {"location": ("https://www.a.ch/",)}),
        "https://www.a.ch/": HttpResponse(200, ""),
    }
    resolver = FakeResolver(addresses=["a.ch", "www.a.ch"])
    outcomes = run_passive_checks(org("a.ch"), CheckContext(resolver, FakeHttp(pages), FakeTls()))
    status = {o.target: o.status for o in outcomes if o.check == "web.headers"}
    assert status == {"a.ch": OutcomeStatus.OK, "www.a.ch": OutcomeStatus.FINDINGS}
