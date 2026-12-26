"""What changed since the last time each check succeeded. No I/O."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum

from sentinelle.models import CheckOutcome, Finding, OutcomeStatus, Severity

type CheckKey = tuple[str, str]  # name and target of a check


@dataclass(frozen=True)
class Past:
    """What was known about one organisation before this run."""

    compared_with: datetime | None  # date of the previous run
    previous: frozenset[CheckKey]  # checks of the previous run, failed or not
    successes: Mapping[CheckKey, tuple[Finding, ...]]  # last successful result of each check


class ChangeKind(StrEnum):
    NEW = "new"
    WORSENED = "worsened"
    IMPROVED = "improved"
    REPLACED = "replaced"  # gone, but the same check found something at least as serious
    FIXED = "fixed"


@dataclass(frozen=True)
class Change:
    kind: ChangeKind
    finding: Finding
    previous: Severity | None = None


@dataclass(frozen=True)
class Diff:
    compared_with: datetime | None
    changes: tuple[Change, ...] = ()
    unchanged: int = 0
    first_seen: int = 0  # findings of checks that had never succeeded before
    not_checked: int = 0
    dropped: tuple[str, ...] = field(default=())  # targets that are not checked any more


def compare(past: Past, outcomes: Iterable[CheckOutcome]) -> Diff:
    current = {(outcome.check, outcome.target): outcome for outcome in outcomes}
    changes: list[Change] = []
    unchanged = first_seen = not_checked = 0
    for key, outcome in current.items():
        if outcome.status is OutcomeStatus.ERROR:
            not_checked += 1
        elif key not in past.successes:
            first_seen += len(outcome.findings)
        else:
            found = _compare_check(past.successes[key], outcome.findings)
            changes += found
            still_there = sum(c.kind not in (ChangeKind.FIXED, ChangeKind.REPLACED) for c in found)
            unchanged += len({f.fingerprint for f in outcome.findings}) - still_there
    order = list(ChangeKind)
    changes.sort(key=lambda change: (order.index(change.kind), -change.finding.severity))
    dropped = {target for _, target in past.previous} - {target for _, target in current}
    return Diff(
        past.compared_with,
        tuple(changes),
        unchanged,
        first_seen,
        not_checked,
        tuple(sorted(dropped)),
    )


def _compare_check(before: tuple[Finding, ...], after: tuple[Finding, ...]) -> list[Change]:
    old = {finding.fingerprint: finding for finding in before}
    new = {finding.fingerprint: finding for finding in after}
    changes = []
    for fingerprint, finding in new.items():
        previous = old[fingerprint].severity if fingerprint in old else None
        if previous is None:
            changes.append(Change(ChangeKind.NEW, finding))
        elif finding.severity != previous:
            worse = finding.severity > previous
            kind = ChangeKind.WORSENED if worse else ChangeKind.IMPROVED
            changes.append(Change(kind, finding, previous))
    appeared = [change.finding.severity for change in changes if change.kind is ChangeKind.NEW]
    for fingerprint, finding in old.items():
        if fingerprint not in new:
            replaced = any(severity >= finding.severity for severity in appeared)
            kind = ChangeKind.REPLACED if replaced else ChangeKind.FIXED
            changes.append(Change(kind, finding))
    return changes
