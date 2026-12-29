"""Command line interface."""

import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from typing import Annotated
from zoneinfo import ZoneInfo

import typer

from sentinelle.catalog import CATALOG
from sentinelle.checks.context import CheckContext
from sentinelle.config import ConfigError, Organisation, load_organisations
from sentinelle.consent import ConsentError, ScopeGuard, load_consents
from sentinelle.diff import Diff, compare
from sentinelle.history import History, HistoryError
from sentinelle.models import CheckOutcome, Finding, OutcomeStatus, Severity
from sentinelle.net.dns import DnspythonResolver
from sentinelle.net.http import HttpClient
from sentinelle.net.tls import TlsClient
from sentinelle.report import build, load_sender, render
from sentinelle.runner import run_passive_checks
from sentinelle.text import printable

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)

ConfigDir = Annotated[
    Path,
    typer.Option(
        envvar="SENTINELLE_CONFIG_DIR", help="Directory with orgs.yaml and the consents/ folder."
    ),
]
DEFAULT_CONFIG_DIR = Path("/etc/sentinelle")
DataDir = Annotated[
    Path,
    typer.Option(envvar="SENTINELLE_DATA_DIR", help="Directory where past results are kept."),
]
DEFAULT_DATA_DIR = Path("/var/lib/sentinelle")
_ZONE = ZoneInfo("Europe/Zurich")


@app.callback()
def main() -> None:
    """Check, from the outside, the public security posture of small organisations."""


def build_context(nameservers: list[str]) -> CheckContext:
    """Create the real network adapters. Replaced in tests."""
    return CheckContext(DnspythonResolver(nameservers=nameservers), HttpClient(), TlsClient())


@contextmanager
def _config_errors() -> Iterator[None]:
    try:
        yield
    except ConfigError as exc:
        typer.echo(printable(f"Configuration error: {exc}", keep_newlines=True), err=True)
        raise typer.Exit(2) from exc


def _select(organisations: tuple[Organisation, ...], slug: str) -> Organisation:
    for organisation in organisations:
        if organisation.slug == slug:
            return organisation
    raise ConfigError(f"unknown organisation {slug!r}")


@app.command()
def run(
    org: Annotated[str | None, typer.Option(help="Only check this organisation (slug).")] = None,
    config_dir: ConfigDir = DEFAULT_CONFIG_DIR,
    data_dir: DataDir = DEFAULT_DATA_DIR,
    save: Annotated[
        bool, typer.Option("--save/--no-save", help="Keep the results for the next comparison.")
    ] = True,
) -> None:
    """Run the passive checks and print what changed, then every finding.

    Exit code: 0 when every check ran, 1 when some could not, 2 for a configuration error.
    """
    with _config_errors():
        organisations = load_organisations(config_dir / "orgs.yaml")
        if org is not None:
            organisations = (_select(organisations, org),)
    servers = os.environ.get("SENTINELLE_NAMESERVERS", "")
    context = build_context([server.strip() for server in servers.split(",") if server.strip()])
    incomplete = False
    with _open_history(data_dir, read_only=not save) as history:
        with _config_errors():  # before any check, so that no result is lost
            pasts = {org.slug: history.latest(org.slug) for org in organisations}
        for organisation in organisations:
            started_at = datetime.now(UTC)
            outcomes = run_passive_checks(organisation, context)
            typer.echo()
            _echo(organisation.name)
            _print_diff(compare(pasts[organisation.slug], outcomes))
            _print_outcomes(outcomes)
            incomplete |= any(outcome.status is OutcomeStatus.ERROR for outcome in outcomes)
            if save:
                try:
                    history.save(organisation.slug, started_at, outcomes)
                    history.prune(organisation.slug, started_at)
                except HistoryError as exc:
                    incomplete = True
                    typer.echo(printable(f"  results not saved: {exc}"), err=True)
    if incomplete:
        raise typer.Exit(1)


@contextmanager
def _open_history(data_dir: Path, *, read_only: bool) -> Iterator[History]:
    with ExitStack() as stack:
        with _config_errors():
            try:
                history = stack.enter_context(History.open(data_dir, read_only=read_only))
            except HistoryError as exc:
                hint = "choose another folder with --data-dir, or use --no-save"
                raise ConfigError(f"{exc} ({hint})") from exc
        yield history


def _date(moment: datetime) -> str:
    return moment.astimezone(_ZONE).strftime("%d.%m.%Y %H:%M")


def _describe(finding: Finding) -> str:
    # A past finding may come from a version that had other checks.
    entry = CATALOG.get(finding.check_id)
    title = "" if entry is None else f"{entry.title} "
    return f"[{finding.severity.name}] {finding.target}: {title}({finding.check_id})"


def _echo(line: str) -> None:
    """Print one line. Part of it may come from the DNS or from a server, so nothing is raw."""
    typer.echo(printable(line))


def _print_diff(diff: Diff) -> None:
    if diff.compared_with is None:
        typer.echo("  first run: nothing to compare with yet")
        return
    typer.echo(f"  compared with {_date(diff.compared_with)}:")
    for change in diff.changes:
        before = "" if change.previous is None else f" (was {change.previous.name})"
        _echo(f"    {change.kind.upper():<9} {_describe(change.finding)}{before}")
    for target in diff.dropped:
        _echo(f"    no longer checked: {target}")
    counts = f"{len(diff.changes)} changed, {diff.unchanged} unchanged"
    if diff.first_seen:
        counts += f", {diff.first_seen} from checks that had never succeeded before"
    typer.echo(f"    {counts}, {diff.not_checked} not checked")
    typer.echo("  all findings:")


def _print_outcomes(outcomes: list[CheckOutcome]) -> None:
    findings = [finding for outcome in outcomes for finding in outcome.findings]
    for finding in sorted(findings, key=lambda finding: -finding.severity):
        _echo(f"  {_describe(finding)}")
    for outcome in outcomes:
        if outcome.status is OutcomeStatus.ERROR:
            _echo(f"  not checked: {outcome.check} on {outcome.target}: {outcome.error}")
    if not findings:
        typer.echo("  no findings")


@app.command("history")
def show_history(
    org: Annotated[str, typer.Argument(help="Slug of the organisation.")],
    config_dir: ConfigDir = DEFAULT_CONFIG_DIR,
    data_dir: DataDir = DEFAULT_DATA_DIR,
) -> None:
    """List the past runs of one organisation, latest first."""
    with _config_errors():
        organisation = _select(load_organisations(config_dir / "orgs.yaml"), org)
        with History.open(data_dir, read_only=True) as history:
            runs = history.runs(organisation.slug)
    _echo(organisation.name)
    for run in runs:
        counts = [f"{run.findings[s]} {s.name}" for s in reversed(Severity) if s in run.findings]
        if run.not_checked:
            counts.append(f"{run.not_checked} not checked")
        typer.echo(f"  {_date(run.started_at)}  {', '.join(counts) or 'no findings'}")
    if not runs:
        typer.echo("  no runs saved yet")


@app.command("report")
def make_report(
    org: Annotated[str, typer.Argument(help="Slug of the organisation.")],
    output: Annotated[Path, typer.Option(help="PDF to create. An existing file is refused.")],
    intro: Annotated[
        Path | None, typer.Option(help="Text file with your opening paragraphs, in French.")
    ] = None,
    since: Annotated[
        datetime | None,
        typer.Option(formats=["%Y-%m-%d"], help="Date of the previous report: say what changed."),
    ] = None,
    config_dir: ConfigDir = DEFAULT_CONFIG_DIR,
    data_dir: DataDir = DEFAULT_DATA_DIR,
) -> None:
    """Make the French report of the last saved run, as a PDF. Contacts no server."""
    with _config_errors():
        organisation = _select(load_organisations(config_dir / "orgs.yaml"), org)
        sender = load_sender(config_dir / "report.yaml")
        opening = "" if intro is None else _read_text(intro)
        with History.open(data_dir, read_only=True) as history:
            now = history.state(organisation.slug)
            if now is None:
                raise ConfigError(f"no results for {org!r}: use `sentinelle run` first")
            earlier = None
            if since is not None:
                next_day = datetime.combine(since.date() + timedelta(days=1), time(), _ZONE)
                earlier = history.state(organisation.slug, before=next_day)
                if earlier is None:
                    raise ConfigError(f"no saved run on or before {since.date()}")
                if earlier.run_at == now.run_at:
                    raise ConfigError(f"no run after {since.date()}: use `sentinelle run` first")
        today = datetime.now(_ZONE).date()
        pdf = render(build(organisation, sender, now, since=earlier, intro=opening, today=today))
        _write_new(output, pdf)
    _echo(f"{organisation.name}: {output}, from the checks of {_date(now.run_at)}")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def _write_new(path: Path, content: bytes) -> None:
    """Create a file that only its owner can read, and never replace one."""
    try:
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
            file.write(content)
    except OSError as exc:
        raise ConfigError(f"cannot create {path}: {exc.strerror}") from exc


@app.command("check-consent")
def check_consent(
    org: Annotated[str, typer.Argument(help="Slug of the organisation.")],
    config_dir: ConfigDir = DEFAULT_CONFIG_DIR,
) -> None:
    """Show whether active checks are allowed, and on which addresses. Sends nothing.

    Exit code: 0 when every configured address is covered, 1 otherwise.
    """
    with _config_errors():
        organisation = _select(load_organisations(config_dir / "orgs.yaml"), org)
        guard = ScopeGuard(organisation, load_consents(config_dir / "consents"))
    try:
        record = guard.require_consent()
    except ConsentError as exc:
        _echo(f"REFUSED: {exc}")
        raise typer.Exit(1) from exc
    _echo(f"Consent {record.id} for {record.client_name}")
    _echo(f"  signed on {record.signed_on} by {record.signatory.name}")
    _echo(f"  valid from {record.valid_from} to {record.expires_on}")
    refused = False
    for ip in organisation.ips:
        try:
            guard.check_address(str(ip))
            _echo(f"  {ip}: in scope")
        except ConsentError as exc:
            refused = True
            _echo(f"  {ip}: REFUSED: {exc}")
    if refused:
        raise typer.Exit(1)
