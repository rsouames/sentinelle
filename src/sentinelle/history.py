"""The results of past runs, in an SQLite file.

Part of what is stored was chosen by servers that are not trusted. Every value is therefore a bound
parameter, and every SQL text is a constant: never build one from strings.
"""

import json
import os
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Self

from sentinelle.config import ConfigError
from sentinelle.diff import CheckKey, Past
from sentinelle.models import CheckOutcome, Finding, OutcomeStatus, Severity

FILE_NAME = "history.sqlite3"
RETENTION = timedelta(days=731)
_VERSION = 1

_CREATE = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    organisation TEXT NOT NULL,
    started_at TEXT NOT NULL  -- UTC, always in the same format, so that text order is time order
) STRICT;
CREATE TABLE IF NOT EXISTS outcomes (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    check_name TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT
) STRICT;
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    outcome_id INTEGER NOT NULL REFERENCES outcomes (id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    target TEXT NOT NULL,
    severity INTEGER NOT NULL,
    evidence TEXT NOT NULL  -- JSON
) STRICT;
CREATE INDEX IF NOT EXISTS runs_by_organisation ON runs (organisation);
CREATE INDEX IF NOT EXISTS outcomes_by_run ON outcomes (run_id);
CREATE INDEX IF NOT EXISTS findings_by_outcome ON findings (outcome_id);
PRAGMA user_version = 1;
COMMIT;
"""

_LAST_RUN = "SELECT id, started_at FROM runs WHERE organisation = ? ORDER BY id DESC LIMIT 1"

_LAST_SUCCESSES = """
SELECT o.check_name, o.target, f.check_id, f.target, f.severity, f.evidence
FROM outcomes AS o LEFT JOIN findings AS f ON f.outcome_id = o.id
WHERE o.id IN (
    SELECT max(o.id) FROM outcomes AS o JOIN runs AS r ON r.id = o.run_id
    WHERE r.organisation = ? AND o.status <> 'error'
    GROUP BY o.check_name, o.target
)
ORDER BY o.id, f.id
"""

_RUN_BEFORE = """
SELECT id, started_at FROM runs WHERE organisation = ? AND started_at < ? ORDER BY id DESC LIMIT 1
"""

_SUCCESSES_UNTIL = """
SELECT o.check_name, o.target, r.started_at, f.check_id, f.target, f.severity, f.evidence
FROM outcomes AS o JOIN runs AS r ON r.id = o.run_id LEFT JOIN findings AS f ON f.outcome_id = o.id
WHERE o.id IN (
    SELECT max(o.id) FROM outcomes AS o JOIN runs AS r ON r.id = o.run_id
    WHERE r.organisation = ? AND r.id <= ? AND o.status <> 'error'
    GROUP BY o.check_name, o.target
)
ORDER BY o.id, f.id
"""

_RUNS = """
SELECT r.id, r.started_at,
    (SELECT count(*) FROM outcomes AS o WHERE o.run_id = r.id AND o.status = 'error')
FROM runs AS r WHERE r.organisation = ? ORDER BY r.id DESC
"""

_SEVERITIES = """
SELECT o.run_id, f.severity, count(*)
FROM runs AS r JOIN outcomes AS o ON o.run_id = r.id JOIN findings AS f ON f.outcome_id = o.id
WHERE r.organisation = ? GROUP BY o.run_id, f.severity
"""

# Keeps the last run, and the last success of each check that is still in it.
_PRUNE = """
WITH last_run AS (SELECT max(id) AS id FROM runs WHERE organisation = :organisation)
DELETE FROM runs
WHERE organisation = :organisation AND started_at < :before
AND id NOT IN (SELECT id FROM last_run)
AND id NOT IN (
    SELECT max(o.run_id) FROM outcomes AS o JOIN runs AS r ON r.id = o.run_id
    WHERE r.organisation = :organisation AND o.status <> 'error'
    AND (o.check_name, o.target) IN (
        SELECT check_name, target FROM outcomes WHERE run_id IN (SELECT id FROM last_run)
    )
    GROUP BY o.check_name, o.target
)
"""


class HistoryError(ConfigError):
    """The history cannot be read or written. The message is meant for the operator."""


@dataclass(frozen=True)
class RunSummary:
    started_at: datetime
    findings: dict[Severity, int]
    not_checked: int


@dataclass(frozen=True)
class CheckState:
    """What is known about one check: its last success, and whether it has failed since."""

    check: str
    target: str
    seen_at: datetime | None  # date of the last success
    findings: tuple[Finding, ...] = ()
    error: str | None = None  # why the last run could not check it


@dataclass(frozen=True)
class State:
    """What is known about one organisation after a run."""

    run_at: datetime
    checks: tuple[CheckState, ...]


@contextmanager
def _errors(place: Path) -> Iterator[None]:
    try:
        yield
    # ValueError: contents that this program did not write, e.g. invalid JSON.
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise HistoryError(f"{place}: {exc}") from exc


def _text(value: str) -> str:
    """SQLite cannot store half of a surrogate pair."""
    return value.encode("utf-8", "backslashreplace").decode("utf-8")


class History:
    """Use as ``with History.open(folder) as history``."""

    def __init__(self, connection: sqlite3.Connection, file: Path) -> None:
        self._connection = connection
        self._file = file

    @classmethod
    @contextmanager
    def open(cls, folder: Path, *, read_only: bool = False) -> Iterator[Self]:
        """Open the history of a folder. Read-only: nothing is created, not even the folder."""
        file = folder / FILE_NAME
        with _errors(file):
            connection = _connect(file, read_only=read_only)
        try:
            yield cls(connection, file)
        finally:
            connection.close()

    def latest(self, organisation: str) -> Past:
        """What the next run must be compared with."""
        with _errors(self._file):
            last_run = self._connection.execute(_LAST_RUN, (_text(organisation),)).fetchone()
            if last_run is None:
                return Past(None, frozenset(), {})
            checks = self._connection.execute(
                "SELECT check_name, target FROM outcomes WHERE run_id = ?", (last_run[0],)
            )
            previous = frozenset((name, target) for name, target in checks)
            successes: dict[CheckKey, tuple[Finding, ...]] = {}
            rows = self._connection.execute(_LAST_SUCCESSES, (_text(organisation),))
            for name, check_target, check_id, target, severity, evidence in rows:
                found = successes.setdefault((name, check_target), ())
                if check_id is not None:
                    finding = Finding(check_id, target, Severity(severity), json.loads(evidence))
                    successes[name, check_target] = (*found, finding)
            return Past(datetime.fromisoformat(last_run[1]), previous, successes)

    def state(self, organisation: str, *, before: datetime | None = None) -> State | None:
        """The checks of the last run (before a date), each with its last success at that time."""
        limit = "9999" if before is None else _timestamp(before)
        with _errors(self._file):
            values = (_text(organisation), limit)
            run = self._connection.execute(_RUN_BEFORE, values).fetchone()
            if run is None:
                return None
            seen: dict[CheckKey, tuple[datetime, tuple[Finding, ...]]] = {}
            rows = self._connection.execute(_SUCCESSES_UNTIL, (_text(organisation), run[0]))
            for name, check_target, seen_at, check_id, target, severity, evidence in rows:
                key = (name, check_target)
                date, found = seen.get(key, (datetime.fromisoformat(seen_at), ()))
                if check_id is not None:
                    finding = Finding(check_id, target, Severity(severity), json.loads(evidence))
                    found = (*found, finding)
                seen[key] = (date, found)
            checks = self._connection.execute(
                "SELECT check_name, target, status, error FROM outcomes WHERE run_id = ?"
                " ORDER BY id",
                (run[0],),
            )
            states = []
            for name, target, status, error in checks:
                last, found = seen.get((name, target), (None, ()))
                failure = (error or "") if status == OutcomeStatus.ERROR else None
                states.append(CheckState(name, target, last, found, failure))
            return State(datetime.fromisoformat(run[1]), tuple(states))

    def save(
        self, organisation: str, started_at: datetime, outcomes: Iterable[CheckOutcome]
    ) -> None:
        """Save one run, whole or not at all."""
        with _errors(self._file), self._transaction():
            run_id = self._connection.execute(
                "INSERT INTO runs (organisation, started_at) VALUES (?, ?)",
                (_text(organisation), _timestamp(started_at)),
            ).lastrowid
            for outcome in outcomes:
                error = None if outcome.error is None else _text(outcome.error)
                outcome_id = self._connection.execute(
                    "INSERT INTO outcomes (run_id, check_name, target, status, error)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (run_id, _text(outcome.check), _text(outcome.target), outcome.status, error),
                ).lastrowid
                self._connection.executemany(
                    "INSERT INTO findings (outcome_id, check_id, target, severity, evidence)"
                    " VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            outcome_id,
                            _text(finding.check_id),
                            _text(finding.target),
                            finding.severity,
                            json.dumps(dict(finding.evidence)),
                        )
                        for finding in outcome.findings
                    ],
                )

    def runs(self, organisation: str) -> list[RunSummary]:
        """Every saved run, latest first."""
        with _errors(self._file):
            counts: dict[int, dict[Severity, int]] = {}
            for run_id, severity, count in self._connection.execute(
                _SEVERITIES, (_text(organisation),)
            ):
                counts.setdefault(run_id, {})[Severity(severity)] = count
            return [
                RunSummary(datetime.fromisoformat(started_at), counts.get(run_id, {}), failed)
                for run_id, started_at, failed in self._connection.execute(
                    _RUNS, (_text(organisation),)
                )
            ]

    def prune(self, organisation: str, now: datetime) -> None:
        """Delete the runs that are too old, unless the next comparison needs them."""
        values = {"organisation": _text(organisation), "before": _timestamp(now - RETENTION)}
        with _errors(self._file), self._transaction():
            self._connection.execute(_PRUNE, values)

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        self._connection.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._connection.execute("COMMIT")
        except BaseException:
            if self._connection.in_transaction:  # SQLite ends it itself when the disk is full
                self._connection.execute("ROLLBACK")
            raise


def _timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="seconds")


def _connect(file: Path, *, read_only: bool) -> sqlite3.Connection:
    missing = read_only and not file.exists()
    if missing:
        connection = sqlite3.connect(":memory:", isolation_level=None)
    elif read_only:
        address = f"{file.resolve().as_uri()}?mode=ro"
        connection = sqlite3.connect(address, uri=True, isolation_level=None)
    else:
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.close(os.open(file, os.O_CREAT | os.O_RDWR, 0o600))  # SQLite would let others read it
        connection = sqlite3.connect(file, isolation_level=None)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > _VERSION:
            raise ValueError("written by a newer version of sentinelle")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        if version < _VERSION and (missing or not read_only):
            connection.executescript(_CREATE)
    except BaseException:
        connection.close()
        raise
    return connection
