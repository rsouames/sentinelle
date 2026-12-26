"""Command line interface."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer

from sentinelle.catalog import CATALOG
from sentinelle.checks.context import CheckContext
from sentinelle.config import ConfigError, Organisation, load_organisations
from sentinelle.consent import ConsentError, ScopeGuard, load_consents
from sentinelle.models import CheckOutcome, OutcomeStatus
from sentinelle.net.dns import DnspythonResolver
from sentinelle.net.http import HttpClient
from sentinelle.net.tls import TlsClient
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
) -> None:
    """Run the passive checks and print the findings.

    Exit code: 0 when every check ran, 1 when some could not, 2 for a configuration error.
    """
    with _config_errors():
        organisations = load_organisations(config_dir / "orgs.yaml")
        if org is not None:
            organisations = (_select(organisations, org),)
    servers = os.environ.get("SENTINELLE_NAMESERVERS", "")
    context = build_context([server.strip() for server in servers.split(",") if server.strip()])
    incomplete = False
    for organisation in organisations:
        outcomes = run_passive_checks(organisation, context)
        _print_outcomes(organisation, outcomes)
        incomplete |= any(outcome.status is OutcomeStatus.ERROR for outcome in outcomes)
    if incomplete:
        raise typer.Exit(1)


def _echo(line: str) -> None:
    """Print one line. Part of it may come from the DNS or from a server, so nothing is raw."""
    typer.echo(printable(line))


def _print_outcomes(organisation: Organisation, outcomes: list[CheckOutcome]) -> None:
    typer.echo()
    _echo(organisation.name)
    findings = [finding for outcome in outcomes for finding in outcome.findings]
    for finding in sorted(findings, key=lambda finding: -finding.severity):
        title = CATALOG[finding.check_id].title
        _echo(f"  [{finding.severity.name}] {finding.target}: {title} ({finding.check_id})")
    for outcome in outcomes:
        if outcome.status is OutcomeStatus.ERROR:
            _echo(f"  not checked: {outcome.check} on {outcome.target}: {outcome.error}")
    if not findings:
        typer.echo("  no findings")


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
