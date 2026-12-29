import sqlite3
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinelle import cli
from sentinelle.checks.context import CheckContext
from sentinelle.history import History, HistoryError
from sentinelle.net.dns import DnsError
from tests.fakes import FakeHttp, FakeResolver, FakeTls

TODAY = date.today()  # noqa: DTZ011
GOOD = {
    "commune-exemple.ch": ["v=spf1 -all"],
    "_dmarc.commune-exemple.ch": ["v=DMARC1; p=reject; rua=mailto:d@commune-exemple.ch"],
}


@pytest.fixture(autouse=True)
def data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "data"
    monkeypatch.setenv("SENTINELLE_DATA_DIR", str(folder))
    return folder


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    (tmp_path / "orgs.yaml").write_text(
        """
- slug: commune-exemple
  name: Commune d'Exemple
  domains: [commune-exemple.ch]
  ips: [8.8.8.8]
  contact_email: a@commune-exemple.ch
  consent_ref: 2026-001
- slug: sans-accord
  name: Sans accord
  domains: [sans-accord.ch]
  contact_email: a@sans-accord.ch
""",
        encoding="utf-8",
    )
    write_consent(tmp_path, expires_on=TODAY + timedelta(days=30))
    return tmp_path


def write_consent(config_dir: Path, *, expires_on: date, ip: str = "8.8.8.8") -> None:
    (config_dir / "consents").mkdir(exist_ok=True)
    (config_dir / "consents" / "2026-001.yaml").write_text(
        f"""
id: 2026-001
client_slug: commune-exemple
client_name: Commune d'Exemple
signatory: {{name: Camille Exemple, role: Syndic}}
signed_on: {TODAY - timedelta(days=60)}
valid_from: {TODAY - timedelta(days=60)}
expires_on: {expires_on}
scope: {{checks: [ports], ips: [{ip}]}}
document_sha256: "{"a" * 64}"
""",
        encoding="utf-8",
    )


def invoke(monkeypatch: pytest.MonkeyPatch, resolver: FakeResolver, *args: str) -> tuple[int, str]:
    monkeypatch.setattr(
        cli, "build_context", lambda _: CheckContext(resolver, FakeHttp(), FakeTls())
    )
    result = CliRunner().invoke(cli.app, list(args))
    return result.exit_code, result.output


def test_run_lists_findings_with_severity_and_french_title(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    code, output = invoke(monkeypatch, FakeResolver(), "run", "--config-dir", str(config_dir))
    assert code == 0
    assert "Commune d'Exemple" in output
    assert "Sans accord" in output
    assert "[HIGH] commune-exemple.ch: Aucune protection contre l'usurpation" in output


def test_run_can_be_limited_to_one_organisation(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    resolver = FakeResolver(txt=GOOD)
    code, output = invoke(
        monkeypatch, resolver, "run", "--org", "commune-exemple", "--config-dir", str(config_dir)
    )
    assert code == 0
    assert "Sans accord" not in output
    assert "[HIGH]" not in output


def test_run_shows_the_most_severe_findings_first(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    _, output = invoke(monkeypatch, FakeResolver(), "run", "--config-dir", str(config_dir))
    first_org = output.split("Sans accord")[0]
    assert first_org.index("[HIGH]") < first_org.index("[LOW]") < first_org.index("[INFO]")


def test_run_exits_with_1_when_a_check_could_not_run(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    resolver = FakeResolver(failing=["_dmarc.sans-accord.ch"])
    code, output = invoke(monkeypatch, resolver, "run", "--config-dir", str(config_dir))
    assert code == 1
    assert "not checked: email.dmarc on sans-accord.ch" in output


def test_configuration_errors_exit_with_2_and_no_traceback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code, output = invoke(monkeypatch, FakeResolver(), "run", "--config-dir", str(tmp_path))
    assert code == 2
    assert "orgs.yaml" in output
    assert "Traceback" not in output


def test_an_unknown_organisation_is_a_configuration_error(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    args = ("check-consent", "absente", "--config-dir", str(config_dir))
    code, output = invoke(monkeypatch, FakeResolver(), *args)
    assert code == 2
    assert "absente" in output


def check_consent(monkeypatch: pytest.MonkeyPatch, config_dir: Path, slug: str) -> tuple[int, str]:
    args = ("check-consent", slug, "--config-dir", str(config_dir))
    return invoke(monkeypatch, FakeResolver(), *args)


def test_check_consent_accepts_a_valid_record(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    code, output = check_consent(monkeypatch, config_dir, "commune-exemple")
    assert code == 0
    assert "2026-001" in output
    assert "Camille Exemple" in output
    assert "8.8.8.8: in scope" in output


def test_check_consent_refuses_an_expired_record(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    write_consent(config_dir, expires_on=TODAY - timedelta(days=2))
    code, output = check_consent(monkeypatch, config_dir, "commune-exemple")
    assert code == 1
    assert "expired" in output


def test_check_consent_flags_configured_addresses_out_of_scope(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    write_consent(config_dir, expires_on=TODAY + timedelta(days=30), ip="8.8.4.4")
    code, output = check_consent(monkeypatch, config_dir, "commune-exemple")
    assert code == 1
    assert "REFUSED" in output


def test_check_consent_refuses_an_organisation_without_record(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    code, output = check_consent(monkeypatch, config_dir, "sans-accord")
    assert code == 1
    assert "no consent" in output


def test_starting_the_tool_prints_nothing_by_itself() -> None:
    # cron mails any output, so a warning from a dependency would become a daily email.
    result = subprocess.run(
        [sys.executable, "-c", "import sentinelle.cli"], capture_output=True, text=True, check=True
    )
    assert (result.stdout, result.stderr) == ("", "")


def test_a_checked_domain_cannot_send_control_codes_to_the_terminal(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    class HostileResolver(FakeResolver):
        def txt(self, name: str) -> list[str]:
            raise DnsError("\x1b[2K\x1b[1Afake\nline")

    monkeypatch.setattr(
        cli, "build_context", lambda _: CheckContext(HostileResolver(), FakeHttp(), FakeTls())
    )
    # color=True: otherwise click removes the codes because the output is not a terminal.
    result = CliRunner().invoke(cli.app, ["run", "--config-dir", str(config_dir)], color=True)
    assert "\\x1b[2K\\x1b[1Afake\\nline" in result.output
    assert "\x1b" not in result.output


# --- history ------------------------------------------------------------------------------------

ONE = ("--org", "commune-exemple")
NO_SPF = {name: records for name, records in GOOD.items() if name.startswith("_dmarc")}


def run_once(
    monkeypatch: pytest.MonkeyPatch,
    config_dir: Path,
    txt: dict[str, list[str]],
    *args: str,
    failing: tuple[str, ...] = (),
) -> str:
    resolver = FakeResolver(txt=txt, failing=failing)
    _, output = invoke(monkeypatch, resolver, "run", *ONE, "--config-dir", str(config_dir), *args)
    return output


def test_the_first_run_is_a_starting_point(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    output = run_once(monkeypatch, config_dir, NO_SPF)
    assert "first run" in output
    assert "NEW" not in output


def test_the_next_runs_say_what_changed(monkeypatch: pytest.MonkeyPatch, config_dir: Path) -> None:
    run_once(monkeypatch, config_dir, GOOD)
    output = run_once(monkeypatch, config_dir, NO_SPF)
    assert "compared with" in output
    assert "NEW       [HIGH] commune-exemple.ch: Aucune liste des serveurs" in output
    output = run_once(monkeypatch, config_dir, NO_SPF)
    assert "NEW" not in output
    # The check fails, then works again: the problem is fixed only then.
    output = run_once(monkeypatch, config_dir, GOOD, failing=("commune-exemple.ch",))
    assert "FIXED" not in output
    output = run_once(monkeypatch, config_dir, GOOD)
    assert "FIXED     [HIGH] commune-exemple.ch: Aucune liste des serveurs" in output


def test_no_save_compares_without_writing(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, data_dir: Path
) -> None:
    run_once(monkeypatch, config_dir, NO_SPF, "--no-save")
    assert not data_dir.exists()
    run_once(monkeypatch, config_dir, GOOD)
    for _ in range(2):
        output = run_once(monkeypatch, config_dir, NO_SPF, "--no-save")
        assert "NEW" in output
        assert "not saved" not in output


def test_an_unusable_data_directory_stops_before_any_check(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, tmp_path: Path
) -> None:
    (tmp_path / "file").write_text("")
    args = ("run", "--config-dir", str(config_dir), "--data-dir", str(tmp_path / "file" / "x"))
    code, output = invoke(monkeypatch, FakeResolver(), *args)
    assert code == 2
    assert "--data-dir" in output
    assert "Commune" not in output


def test_a_failed_save_still_prints_the_results(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    def full(*_: object) -> None:
        raise HistoryError("disk full")

    monkeypatch.setattr(History, "save", full)
    code, output = invoke(monkeypatch, FakeResolver(), "run", "--config-dir", str(config_dir))
    assert code == 1
    assert "not saved: disk full" in output
    assert "Commune d'Exemple" in output
    assert "Sans accord" in output


def test_a_result_from_an_older_version_can_still_be_shown(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, data_dir: Path
) -> None:
    run_once(monkeypatch, config_dir, NO_SPF)
    with sqlite3.connect(data_dir / "history.sqlite3") as connection:
        connection.execute("UPDATE findings SET check_id = 'email.spf.retired'")
    assert "email.spf.retired" in run_once(monkeypatch, config_dir, GOOD)


def test_history_lists_the_runs(monkeypatch: pytest.MonkeyPatch, config_dir: Path) -> None:
    args = ("history", "commune-exemple", "--config-dir", str(config_dir))
    code, output = invoke(monkeypatch, FakeResolver(), *args)
    assert (code, "no runs" in output) == (0, True)
    run_once(monkeypatch, config_dir, NO_SPF)
    run_once(monkeypatch, config_dir, GOOD, failing=("_dmarc.commune-exemple.ch",))
    code, output = invoke(monkeypatch, FakeResolver(), *args)
    assert code == 0
    latest, first = output.strip().splitlines()[1:]
    assert "1 HIGH" in first
    assert "not checked" not in first
    assert "HIGH" not in latest
    assert "1 not checked" in latest


def test_a_run_deletes_the_results_that_are_too_old(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, data_dir: Path
) -> None:
    run_once(monkeypatch, config_dir, GOOD)
    with sqlite3.connect(data_dir / "history.sqlite3") as connection:
        connection.execute("UPDATE runs SET started_at = '2020-01-01T00:00:00+00:00'")
    run_once(monkeypatch, config_dir, GOOD)
    with History.open(data_dir, read_only=True) as past:
        assert [run.started_at.year > 2020 for run in past.runs("commune-exemple")] == [True]


# --- report ---------------------------------------------------------------------------------------


def make_report(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, *options: str
) -> tuple[int, str, Path]:
    (config_dir / "report.yaml").write_text("name: Camille Exemple\nlines: [camille@exemple.ch]\n")
    output = config_dir / "rapport.pdf"
    args = ("--config-dir", str(config_dir), "--output", str(output), *options)
    code, text = invoke(monkeypatch, FakeResolver(), "report", "commune-exemple", *args)
    return code, text, output


def test_report_writes_a_private_pdf_and_never_replaces_one(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path
) -> None:
    run_once(monkeypatch, config_dir, NO_SPF)
    (config_dir / "intro.txt").write_text("Bonne année.", encoding="utf-8")
    intro = ("--intro", str(config_dir / "intro.txt"))
    code, text, output = make_report(monkeypatch, config_dir, *intro)
    assert (code, output.read_bytes()[:5]) == (0, b"%PDF-"), text
    assert output.stat().st_mode & 0o777 == 0o600
    before = output.read_bytes()
    code, text, _ = make_report(monkeypatch, config_dir)
    assert (code, "exists" in text) == (2, True)
    assert output.read_bytes() == before


def test_report_needs_a_saved_run(monkeypatch: pytest.MonkeyPatch, config_dir: Path) -> None:
    code, text, output = make_report(monkeypatch, config_dir)
    assert (code, "sentinelle run" in text, output.exists()) == (2, True, False)


def test_report_since_a_date(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, data_dir: Path
) -> None:
    run_once(monkeypatch, config_dir, NO_SPF)
    with sqlite3.connect(data_dir / "history.sqlite3") as connection:
        connection.execute("UPDATE runs SET started_at = '2026-11-27T22:30:00+00:00'")
    code, text, _ = make_report(monkeypatch, config_dir, "--since", "2026-11-27")
    assert (code, "no run after" in text) == (2, True)
    run_once(monkeypatch, config_dir, GOOD)
    code, text, _ = make_report(monkeypatch, config_dir, "--since", "2026-11-26")
    assert (code, "no saved run" in text) == (2, True)
    code, text, output = make_report(monkeypatch, config_dir, "--since", "2026-11-27")
    assert (code, output.exists()) == (0, True), text


@pytest.mark.parametrize("problem", ["sender", "intro", "folder"])
def test_report_explains_a_missing_file(
    monkeypatch: pytest.MonkeyPatch, config_dir: Path, problem: str
) -> None:
    run_once(monkeypatch, config_dir, GOOD)
    options = {
        "sender": ("--config-dir", str(config_dir)),
        "intro": ("--intro", str(config_dir / "absent.txt")),
        "folder": ("--output", str(config_dir / "absent" / "r.pdf")),
    }[problem]
    if problem == "sender":
        args = ("report", "commune-exemple", *options, "--output", str(config_dir / "r.pdf"))
        code, text = invoke(monkeypatch, FakeResolver(), *args)
    else:
        code, text, _ = make_report(monkeypatch, config_dir, *options)
    assert code == 2
    assert "Configuration error" in text
    assert "Traceback" not in text
