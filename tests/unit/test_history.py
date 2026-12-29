import ast
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinelle import history
from sentinelle.diff import Past
from sentinelle.history import RETENTION, History, HistoryError
from sentinelle.models import CheckOutcome, Finding, Severity

NOW = datetime(2026, 12, 26, 20, 0, tzinfo=UTC)
WEEK = timedelta(days=7)
HOSTILE = [
    "'; DROP TABLE runs; --",
    '"; DELETE FROM findings; --',
    "x' OR '1'='1",
    "x') UNION SELECT 1,2,3,4,5,6 --",
    "?1 :name @p $q %s {0}",
    "nul\x00byte",
    "\x1b[2K é 漢 \U0001f600",
    "lone surrogate \ud800",
]


def outcome(check: str = "web.tls", target: str = "a.ch", *names: str) -> CheckOutcome:
    findings = [Finding(name, target, Severity.HIGH, {"n": 1}) for name in names]
    return CheckOutcome.completed(check, target, findings)


def dump(folder: Path) -> list[str]:
    with sqlite3.connect(folder / "history.sqlite3") as connection:
        return list(connection.iterdump())


def test_an_empty_history_has_nothing_to_compare_with(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        assert past.latest("x") == Past(None, frozenset(), {})
        assert past.runs("x") == []


def test_findings_survive_a_round_trip(tmp_path: Path) -> None:
    finding = Finding("web.tls.x", "b.ch", Severity.MEDIUM, {"names": ["é", "b"], "left": 3})
    with History.open(tmp_path) as past:
        past.save("x", NOW, [CheckOutcome.completed("web.tls", "a.ch", [finding])])
    with History.open(tmp_path) as past:
        latest = past.latest("x")
    assert latest.compared_with == NOW
    assert latest.previous == {("web.tls", "a.ch")}
    assert latest.successes == {("web.tls", "a.ch"): (finding,)}


def test_the_last_success_is_kept_through_failures(tmp_path: Path) -> None:
    failed = CheckOutcome.failed("web.tls", "a.ch", "timeout")
    with History.open(tmp_path) as past:
        past.save("x", NOW - 2 * WEEK, [outcome("web.tls", "a.ch", "web.tls.x")])
        past.save("x", NOW - WEEK, [failed])
        latest = past.latest("x")
        assert [f.check_id for f in latest.successes["web.tls", "a.ch"]] == ["web.tls.x"]
        assert latest.compared_with == NOW - WEEK
        past.save("x", NOW, [outcome()])  # a clean result replaces it
        assert past.latest("x").successes == {("web.tls", "a.ch"): ()}


def test_organisations_are_separate(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past.save("x", NOW, [outcome()])
        assert past.latest("y").compared_with is None
        assert past.runs("y") == []


def test_runs_are_listed_from_the_latest(tmp_path: Path) -> None:
    findings = [Finding("a", "a.ch", Severity.HIGH), Finding("b", "a.ch", Severity.LOW)]
    with History.open(tmp_path) as past:
        past.save("x", NOW - WEEK, [CheckOutcome.completed("c", "a.ch", findings)])
        past.save("x", NOW, [outcome(), CheckOutcome.failed("d", "a.ch", "e")])
        latest, first = past.runs("x")
    assert (latest.started_at, latest.findings, latest.not_checked) == (NOW, {}, 1)
    assert first.findings == {Severity.HIGH: 1, Severity.LOW: 1}
    assert first.not_checked == 0


# --- SQL injection ------------------------------------------------------------------------------


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_is_only_ever_data(tmp_path: Path, text: str) -> None:
    hostile = Finding(text, text, Severity.LOW, {text: [text]})
    failed = CheckOutcome.failed("web.hsts", text, text)
    with History.open(tmp_path) as past:
        past.save("victim", NOW, [outcome("web.tls", "a.ch", "web.tls.x")])
        past.save(text, NOW, [CheckOutcome.completed(text, text, [hostile]), failed])
        assert len(past.runs(text)) == 1
        ((found,),) = past.latest(text).successes.values()
        assert found.evidence == {text: [text]}
        # Nothing else was read, changed or deleted.
        assert len(past.runs("victim")) == 1
        assert set(past.latest("victim").successes) == {("web.tls", "a.ch")}
        past.prune(text, NOW)
    tables = [line for line in dump(tmp_path) if line.startswith("CREATE TABLE")]
    assert len(tables) == 3


def test_every_sql_text_in_the_code_is_a_constant() -> None:
    package = Path(history.__file__).parent
    calls = []
    for file in package.rglob("*.py"):
        tree = ast.parse(file.read_text("utf-8"))
        constants = {
            target.id
            for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
            for target in node.targets
            if isinstance(target, ast.Name)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"execute", "executemany", "executescript"}
            ):
                sql = node.args[0]
                fixed = isinstance(sql, ast.Constant) or (
                    isinstance(sql, ast.Name) and sql.id in constants
                )
                assert fixed, f"{file.name}:{node.lineno}: SQL that is not a constant"
                calls.append(node)
    assert len(calls) > 5  # the test does look at the right thing


# --- retention ----------------------------------------------------------------------------------


def test_old_runs_are_deleted_with_their_contents(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past.save("x", NOW - RETENTION - WEEK, [outcome("web.tls", "a.ch", "old")])
        past.save("x", NOW - RETENTION + WEEK, [outcome("web.tls", "a.ch", "kept")])
        past.save("x", NOW, [outcome()])
        past.prune("x", NOW)
        assert [run.started_at for run in past.runs("x")] == [NOW, NOW - RETENTION + WEEK]
    text = "\n".join(dump(tmp_path))
    assert "'kept'" in text
    assert "'old'" not in text


def test_the_last_success_is_never_deleted_while_it_is_needed(tmp_path: Path) -> None:
    long_ago = NOW - RETENTION - WEEK
    with History.open(tmp_path) as past:
        past.save("x", long_ago, [outcome("web.tls", "a.ch", "web.tls.x")])
        past.save("x", NOW, [CheckOutcome.failed("web.tls", "a.ch", "timeout")])
        past.prune("x", NOW)
        assert past.latest("x").successes[("web.tls", "a.ch")]


def test_a_target_that_left_the_configuration_does_not_keep_old_runs(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past.save("x", NOW - RETENTION - WEEK, [outcome("web.tls", "gone.ch")])
        past.save("x", NOW, [outcome()])
        past.prune("x", NOW)
        assert len(past.runs("x")) == 1


def test_deleting_does_not_touch_other_organisations(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        for slug in ("x", "y"):
            past.save(slug, NOW - RETENTION - WEEK, [outcome()])
            past.save(slug, NOW, [outcome()])
        past.prune("x", NOW)
        assert (len(past.runs("x")), len(past.runs("y"))) == (1, 2)


# --- file ---------------------------------------------------------------------------------------


def test_only_the_owner_can_read_the_file(tmp_path: Path) -> None:
    folder = tmp_path / "new" / "data"
    with History.open(folder):
        pass
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert stat.S_IMODE((folder / "history.sqlite3").stat().st_mode) == 0o600


def test_a_run_is_saved_whole_or_not_at_all(tmp_path: Path) -> None:
    broken = CheckOutcome.completed("web.hsts", "a.ch", [Finding("x", "a.ch", None)])  # type: ignore[arg-type]
    with History.open(tmp_path) as past:
        with pytest.raises(HistoryError):
            past.save("x", NOW, [outcome(), broken])
        assert past.runs("x") == []
        past.save("x", NOW, [outcome()])  # still usable
        assert len(past.runs("x")) == 1


def test_read_only_never_writes(tmp_path: Path) -> None:
    with History.open(tmp_path / "missing", read_only=True) as past:
        assert past.latest("x").compared_with is None
    assert not (tmp_path / "missing").exists()
    folder = tmp_path / "a?mode=rwc#b%41"  # characters that mean something in a file: address
    with History.open(folder) as past:
        past.save("x", NOW, [outcome()])
    with History.open(folder, read_only=True) as past:
        assert past.latest("x").compared_with == NOW
        with pytest.raises(HistoryError, match="readonly"):
            past.save("x", NOW, [outcome()])


@pytest.mark.parametrize("read_only", [False, True])
def test_a_file_that_is_not_a_history_is_refused(tmp_path: Path, read_only: bool) -> None:
    file = tmp_path / "history.sqlite3"
    file.write_bytes(b"something else" * 100)
    with (
        pytest.raises(HistoryError, match=r"history\.sqlite3"),
        History.open(tmp_path, read_only=read_only),
    ):
        pass
    assert file.read_bytes() == b"something else" * 100


def test_a_history_from_a_newer_version_is_refused(tmp_path: Path) -> None:
    with History.open(tmp_path):
        pass
    with sqlite3.connect(tmp_path / "history.sqlite3") as connection:
        connection.execute("PRAGMA user_version = 99")
    with pytest.raises(HistoryError, match="newer"), History.open(tmp_path):
        pass


def test_a_folder_that_cannot_be_created_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("")
    with pytest.raises(HistoryError), History.open(tmp_path / "file" / "data"):
        pass


def test_damaged_contents_are_an_error_not_a_crash(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past.save("x", NOW, [outcome("web.tls", "a.ch", "web.tls.x")])
    with sqlite3.connect(tmp_path / "history.sqlite3") as connection:
        connection.execute("UPDATE findings SET evidence = '{'")
    with History.open(tmp_path) as past, pytest.raises(HistoryError):
        past.latest("x")


def test_a_full_disk_is_reported_as_such_and_can_be_retried(tmp_path: Path) -> None:
    many = [outcome("web.tls", f"{n}.ch", "x" * 5000) for n in range(200)]
    with History.open(tmp_path) as past:
        connection = past._connection
        connection.execute("PRAGMA max_page_count = 20")
        with pytest.raises(HistoryError, match="full"):
            past.save("x", NOW, many)
        connection.execute("PRAGMA max_page_count = 100000")
        past.save("x", NOW, many)
        assert len(past.runs("x")) == 1


def test_a_commit_refused_because_of_a_reader_can_be_retried(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past._connection.execute("PRAGMA busy_timeout = 0")
        other = sqlite3.connect(tmp_path / "history.sqlite3", isolation_level=None)
        other.execute("BEGIN")
        other.execute("SELECT count(*) FROM runs").fetchone()
        with pytest.raises(HistoryError, match="locked"):
            past.save("x", NOW, [outcome()])
        other.close()
        past.save("x", NOW, [outcome()])
        assert len(past.runs("x")) == 1


def test_the_last_run_is_never_deleted(tmp_path: Path) -> None:
    # Even when it is old and nothing in it succeeded.
    with History.open(tmp_path) as past:
        past.save("x", NOW, [CheckOutcome.failed("web.tls", "a.ch", "timeout")])
        past.prune("x", NOW + RETENTION + WEEK)
        assert len(past.runs("x")) == 1


# --- state for the report -------------------------------------------------------------------------


def test_the_state_joins_the_last_run_with_the_last_successes(tmp_path: Path) -> None:
    error = CheckOutcome.failed("web.tls", "a.ch", "timeout")
    never = CheckOutcome.failed("web.hsts", "a.ch", "refused")
    with History.open(tmp_path) as past:
        past.save("x", NOW - 2 * WEEK, [outcome("web.tls", "a.ch", "web.tls.x"), outcome("old")])
        past.save("x", NOW, [error, never, outcome("email.spf")])
        state = past.state("x")
    assert state is not None
    assert state.run_at == NOW
    tls, hsts, spf = state.checks
    assert (tls.seen_at, tls.error) == (NOW - 2 * WEEK, "timeout")
    assert [f.check_id for f in tls.findings] == ["web.tls.x"]
    assert (hsts.seen_at, hsts.findings, hsts.error) == (None, (), "refused")
    assert (spf.seen_at, spf.findings, spf.error) == (NOW, (), None)


def test_the_state_at_an_earlier_date_ignores_what_came_later(tmp_path: Path) -> None:
    with History.open(tmp_path) as past:
        past.save("x", NOW - WEEK, [outcome("web.tls", "a.ch", "web.tls.x")])
        past.save("x", NOW, [outcome("web.tls", "a.ch")])
        past.save("y", NOW - 3 * WEEK, [outcome()])
        earlier = past.state("x", before=NOW)
        assert earlier is not None
        assert earlier.run_at == NOW - WEEK
        assert [f.check_id for f in earlier.checks[0].findings] == ["web.tls.x"]
        assert past.state("x", before=NOW - WEEK) is None
        assert past.state("absent") is None


@pytest.mark.parametrize("text", HOSTILE)
def test_the_state_treats_hostile_text_as_data(tmp_path: Path, text: str) -> None:
    with History.open(tmp_path) as past:
        past.save("victim", NOW, [outcome("web.tls", "a.ch", "web.tls.x")])
        assert past.state(text) is None
