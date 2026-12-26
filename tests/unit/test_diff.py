from datetime import UTC, datetime

from sentinelle.diff import ChangeKind, Diff, Past, compare
from sentinelle.models import CheckOutcome, Finding, Severity

BEFORE = datetime(2026, 12, 19, tzinfo=UTC)
TLS = ("web.tls", "a.ch")


def finding(name: str, severity: Severity = Severity.HIGH, target: str = "a.ch") -> Finding:
    return Finding(name, target, severity)


def tls(*findings: Finding) -> CheckOutcome:
    return CheckOutcome.completed("web.tls", "a.ch", findings)


def changes(past: tuple[Finding, ...], *now: Finding) -> list[tuple[ChangeKind, str]]:
    diff = compare(Past(BEFORE, frozenset({TLS}), {TLS: past}), [tls(*now)])
    return [(change.kind, change.finding.check_id) for change in diff.changes]


def test_new_fixed_and_unchanged() -> None:
    past = Past(BEFORE, frozenset({TLS}), {TLS: (finding("web.tls.x"), finding("web.tls.y"))})
    diff = compare(past, [tls(finding("web.tls.y"), finding("web.tls.z", Severity.LOW))])
    assert [(c.kind, c.finding.check_id) for c in diff.changes] == [
        (ChangeKind.NEW, "web.tls.z"),
        (ChangeKind.FIXED, "web.tls.x"),
    ]
    assert (diff.unchanged, diff.first_seen, diff.not_checked) == (1, 0, 0)
    assert diff.compared_with == BEFORE


def test_severity_changes_keep_the_previous_severity() -> None:
    old = finding("web.tls.x", Severity.MEDIUM)
    past = Past(BEFORE, frozenset({TLS}), {TLS: (old,)})
    (worse,) = compare(past, [tls(finding("web.tls.x", Severity.HIGH))]).changes
    assert (worse.kind, worse.previous) == (ChangeKind.WORSENED, Severity.MEDIUM)
    assert worse.finding.severity is Severity.HIGH
    (better,) = compare(past, [tls(finding("web.tls.x", Severity.LOW))]).changes
    assert (better.kind, better.previous) == (ChangeKind.IMPROVED, Severity.MEDIUM)


def test_a_failed_check_does_not_fix_anything() -> None:
    past = Past(BEFORE, frozenset({TLS}), {TLS: (finding("web.tls.x"),)})
    diff = compare(past, [CheckOutcome.failed("web.tls", "a.ch", "timeout")])
    assert diff.changes == ()
    assert diff.not_checked == 1
    assert diff.dropped == ()


def test_a_problem_replaced_by_one_at_least_as_serious_is_not_fixed() -> None:
    soon = finding("web.tls.expires_soon", Severity.MEDIUM)
    assert changes((soon,), finding("web.tls.expired")) == [
        (ChangeKind.NEW, "web.tls.expired"),
        (ChangeKind.REPLACED, "web.tls.expires_soon"),
    ]
    # But it is when what remains is less serious.
    assert (ChangeKind.FIXED, "web.tls.expired") in changes((finding("web.tls.expired"),), soon)


def test_the_first_success_of_a_check_is_a_starting_point() -> None:
    now = tls(finding("web.tls.x"))
    first_run = compare(Past(None, frozenset(), {}), [now])
    assert (first_run.compared_with, first_run.changes, first_run.first_seen) == (None, (), 1)
    # The same for a check that has only failed until now.
    failed_until_now = compare(Past(BEFORE, frozenset({TLS}), {}), [now])
    assert (failed_until_now.changes, failed_until_now.first_seen) == ((), 1)


def test_a_target_that_is_not_checked_any_more_is_not_fixed() -> None:
    previous = frozenset({TLS, ("web.hsts", "old.ch"), ("web.tls", "old.ch")})
    past = Past(BEFORE, previous, {("web.tls", "old.ch"): (finding("x", target="old.ch"),)})
    diff = compare(past, [tls()])
    assert diff.changes == ()
    assert diff.dropped == ("old.ch",)


def test_a_target_is_only_dropped_when_none_of_its_checks_ran() -> None:
    past = Past(BEFORE, frozenset({TLS, ("web.retired", "a.ch")}), {})
    assert compare(past, [tls()]).dropped == ()


def test_the_target_of_a_finding_may_differ_from_the_target_of_its_check() -> None:
    # A DKIM key is reported under its own name, but the check runs on the domain.
    key = ("email.dkim", "a.ch")
    weak = finding("email.dkim.weak_key", target="s1._domainkey.a.ch")
    past = Past(BEFORE, frozenset({key}), {key: (weak,)})
    diff = compare(past, [CheckOutcome.completed(*key, [])])
    assert [c.kind for c in diff.changes] == [ChangeKind.FIXED]


def test_the_most_serious_changes_come_first_within_each_kind() -> None:
    past = Past(BEFORE, frozenset({TLS}), {TLS: ()})
    now = tls(finding("web.tls.a", Severity.LOW), finding("web.tls.b", Severity.CRITICAL))
    assert [c.finding.check_id for c in compare(past, [now]).changes] == ["web.tls.b", "web.tls.a"]


def test_a_check_listed_twice_counts_once() -> None:
    past = Past(BEFORE, frozenset({TLS}), {TLS: ()})
    diff: Diff = compare(past, [tls(finding("web.tls.x")), tls(finding("web.tls.x"))])
    assert len(diff.changes) == 1


def test_a_problem_replaced_by_an_equally_serious_one_is_not_fixed() -> None:
    kinds = [kind for kind, _ in changes((finding("web.tls.x"),), finding("web.tls.y"))]
    assert kinds == [ChangeKind.NEW, ChangeKind.REPLACED]
