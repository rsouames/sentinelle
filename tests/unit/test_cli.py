import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentinelle import cli
from sentinelle.checks.context import CheckContext
from sentinelle.net.dns import DnsError
from tests.fakes import FakeHttp, FakeResolver, FakeTls

TODAY = date.today()  # noqa: DTZ011
GOOD = {
    "commune-exemple.ch": ["v=spf1 -all"],
    "_dmarc.commune-exemple.ch": ["v=DMARC1; p=reject; rua=mailto:d@commune-exemple.ch"],
}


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
