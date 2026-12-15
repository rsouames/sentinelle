from sentinelle.models import CheckOutcome, Finding, OutcomeStatus, Severity


def make_finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "check_id": "email.spf.missing",
        "target": "example.ch",
        "severity": Severity.HIGH,
        "evidence": {},
    }
    return Finding(**(values | overrides))  # type: ignore[arg-type]


def test_severities_are_ordered_from_info_to_critical() -> None:
    assert Severity.INFO < Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


def test_fingerprint_ignores_evidence_and_severity() -> None:
    # Days left on a certificate change daily: that must not look like a new issue.
    before = make_finding(severity=Severity.MEDIUM, evidence={"days_left": 20})
    after = make_finding(severity=Severity.HIGH, evidence={"days_left": 5})
    assert before.fingerprint == after.fingerprint


def test_fingerprint_differs_per_target_and_per_check() -> None:
    reference = make_finding()
    assert make_finding(target="other.ch").fingerprint != reference.fingerprint
    assert make_finding(check_id="email.spf.ptr").fingerprint != reference.fingerprint


def test_completed_outcome_without_findings_is_ok() -> None:
    assert CheckOutcome.completed("email.spf", "example.ch", []).status is OutcomeStatus.OK


def test_completed_outcome_with_findings_reports_them() -> None:
    finding = make_finding()
    outcome = CheckOutcome.completed("email.spf", "example.ch", [finding])
    assert outcome.status is OutcomeStatus.FINDINGS
    assert outcome.findings == (finding,)


def test_failed_outcome_keeps_the_error_and_is_not_ok() -> None:
    outcome = CheckOutcome.failed("email.spf", "example.ch", "timeout")
    assert outcome.status is OutcomeStatus.ERROR
    assert outcome.error == "timeout"
