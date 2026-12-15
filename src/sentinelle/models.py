"""Core value types shared by the checks, the storage layer and the reports."""

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Any, Self


class Severity(IntEnum):
    """Severity of a finding. Ordered, so that thresholds and "worsened" are comparisons."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    """One issue (or one notable fact) observed on one target."""

    check_id: str
    target: str
    severity: Severity
    evidence: Mapping[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Identity of the issue across runs.

        Evidence and severity are left out on purpose: a certificate with 20 days left and the
        same one with 19 days left are the same issue.
        """
        return hashlib.sha256(f"{self.check_id}|{self.target}".encode()).hexdigest()


class OutcomeStatus(StrEnum):
    OK = "ok"
    FINDINGS = "findings"
    ERROR = "error"


@dataclass(frozen=True)
class CheckOutcome:
    """Result of running one check on one target.

    An error is not the absence of findings: the diff relies on this to avoid reporting an issue
    as fixed when the check simply could not run.
    """

    check: str
    target: str
    status: OutcomeStatus
    findings: tuple[Finding, ...] = ()
    error: str | None = None

    @classmethod
    def completed(cls, check: str, target: str, findings: Iterable[Finding]) -> Self:
        found = tuple(findings)
        status = OutcomeStatus.FINDINGS if found else OutcomeStatus.OK
        return cls(check, target, status, found)

    @classmethod
    def failed(cls, check: str, target: str, error: str) -> Self:
        return cls(check, target, OutcomeStatus.ERROR, error=error)
