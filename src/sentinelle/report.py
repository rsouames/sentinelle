"""The French report: a letter for the client, then notes for its IT provider.

``build`` decides what is said and ``render`` makes the PDF. Part of the text was chosen by servers
that are not trusted: it is given to Typst as data, and the template itself is a constant.
"""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from importlib import resources
from pathlib import Path
from zoneinfo import ZoneInfo

import typst
import yaml
from pydantic import Field, ValidationError

from sentinelle import french
from sentinelle.catalog import CATALOG
from sentinelle.config import ConfigError, Organisation, StrictModel, read_yaml
from sentinelle.diff import ChangeKind, Past, compare
from sentinelle.french import Span, Text
from sentinelle.history import CheckState, State
from sentinelle.models import CheckOutcome, Finding, Severity
from sentinelle.text import printable

_ZONE = ZoneInfo("Europe/Zurich")
_ORDER = list(CATALOG)
# Checks that say nothing about a domain that receives no mail.
_NEED_MAIL = {"email.dkim", "email.mta_sts", "email.tls_rpt"}


class Sender(StrictModel):
    """Who signs the report."""

    name: str = Field(min_length=1)
    lines: tuple[str, ...] = ()


class CheckTexts(StrictModel):
    name: str = Field(min_length=1)
    in_order: str | None = None


def _load_check_texts() -> dict[str, CheckTexts]:
    text = (resources.files("sentinelle.data") / "checks.yaml").read_text("utf-8")
    return {name: CheckTexts.model_validate(value) for name, value in yaml.safe_load(text).items()}


CHECK_TEXTS = _load_check_texts()


@dataclass(frozen=True)
class Problem:
    """A paragraph of the letter."""

    title: Text
    text: Text
    where: str  # the addresses, when it is not obvious


@dataclass(frozen=True)
class Seen:
    target: str
    text: Text


@dataclass(frozen=True)
class Note:
    """One problem, for the provider."""

    targets: list[str]
    title: Text
    seen: list[Seen]
    fix: Text


@dataclass(frozen=True)
class Changes:
    since: str
    fixed: list[Text] = field(default_factory=list)
    better: list[Text] = field(default_factory=list)
    worse: list[Text] = field(default_factory=list)
    new: list[Text] = field(default_factory=list)


@dataclass(frozen=True)
class Report:
    sender: str
    sender_lines: list[str]
    recipient: list[str]
    date: str
    checked_on: str
    subject: str
    intro: list[Text]
    changes: Changes | None
    urgent: list[Problem]
    later: list[Problem]
    in_order: list[Text]
    not_checked: str
    notes: list[Note]
    failures: list[Seen]


def load_sender(path: Path) -> Sender:
    try:
        return Sender.model_validate(read_yaml(path))
    except ValidationError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def build(
    organisation: Organisation,
    sender: Sender,
    now: State,
    *,
    since: State | None,
    intro: str,
    today: date,
) -> Report:
    """Decide what the report says about the latest results."""
    groups = _group(now)
    problems = [(_worst(group), _problem(organisation, now, group)) for group in groups]
    websites = any(check.check.startswith("web.") for check in now.checks)
    place = "site web" if websites else "nom de domaine"
    failed = [check for check in now.checks if check.error is not None]
    names = list(dict.fromkeys(_check_texts(check.check).name for check in failed))
    return Report(
        sender=_own(sender.name),
        sender_lines=[_own(line) for line in sender.lines],
        recipient=[_own(line) for line in (organisation.name, organisation.attention) if line],
        date=french.long_date(today),
        checked_on=_day(now.run_at),
        subject=f"Sécurité de votre messagerie et de votre {place}",
        intro=[
            french.spans(printable(" ".join(paragraph.split())))
            for paragraph in intro.replace("\r\n", "\n").split("\n\n")
            if paragraph.strip()
        ],
        changes=None if since is None else _changes(since, now),
        urgent=[problem for worst, problem in problems if worst >= Severity.HIGH],
        later=[problem for worst, problem in problems if worst == Severity.MEDIUM],
        in_order=_in_order(now),
        not_checked=_own(french.enumerate_words(names)) if names else "",
        notes=[_note(group) for group in groups],
        failures=_failures(failed),
    )


def render(report: Report) -> bytes:
    """Make the PDF. Nothing is read but our own files, and nothing is downloaded."""
    data = json.dumps(asdict(report))
    with resources.as_file(resources.files("sentinelle.data")) as folder:
        try:
            pdf = typst.compile(
                folder / "letter.typ",
                root=folder,
                font_paths=[folder / "fonts"],
                ignore_system_fonts=True,
                sys_inputs={"report": data},
                timestamp=datetime(2000, 1, 1, tzinfo=UTC),  # same report, same file
            )
        except typst.TypstError as exc:
            raise ConfigError(f"the PDF cannot be made: {exc}") from exc
    if not isinstance(pdf, bytes):
        raise ConfigError("the PDF cannot be made")
    return pdf


type _Group = list[tuple[Finding, CheckState]]  # the same problem, on one or more targets


def _group(state: State) -> list[_Group]:
    """The problems, the most serious first."""
    groups: dict[str, _Group] = {}
    for check in state.checks:
        for finding in check.findings:
            if finding.check_id not in CATALOG:
                raise ConfigError(
                    f"{finding.check_id} comes from another version: use `sentinelle run` first"
                )
            groups.setdefault(finding.check_id, []).append((finding, check))
    return sorted(
        groups.values(), key=lambda group: (-_worst(group), _ORDER.index(group[0][0].check_id))
    )


def _worst(group: _Group) -> Severity:
    return max(finding.severity for finding, _ in group)


def _problem(organisation: Organisation, state: State, group: _Group) -> Problem:
    entry = CATALOG[group[0][0].check_id]
    affected = {check.target for _, check in group}
    names = {check.check for _, check in group}
    others = {check.target for check in state.checks if check.check in names} - affected
    where = ""
    if len(organisation.domains) > 1 or others:
        where = french.enumerate_words(_unique(check.target for _, check in group))
    return Problem(french.spans(entry.title), french.spans(entry.explanation), where)


def _note(group: _Group) -> Note:
    entry = CATALOG[group[0][0].check_id]
    targets = _unique(finding.target for finding, _ in group)
    seen: list[Seen] = []
    for finding, check in group:
        text = _observation(finding, check)
        if text not in [other.text for other in seen]:
            seen.append(Seen(printable(finding.target), text))
    fix = entry.fix[0].lower() + entry.fix[1:]
    if len(targets) == 1:
        fix = fix.replace("<domaine>", targets[0])
    return Note(targets, french.spans(entry.title), seen, french.spans(fix))


def _observation(finding: Finding, check: CheckState) -> Text:
    text = french.fill(CATALOG[finding.check_id].observed, finding.evidence)
    for name in ("error", "reason"):
        if name in finding.evidence:
            detail = french.reason(str(finding.evidence[name]))
            text = [*text, Span(" Détail\u00a0: "), *detail, Span(".")]
    if check.error is not None and check.seen_at is not None:
        day = _day(check.seen_at)
        text = [*text, Span(f" Vu le {day}, le contrôle n’a pas pu être refait depuis.")]
    return text


def _failures(checks: list[CheckState]) -> list[Seen]:
    """The checks that could not run, together when the address and the cause are the same."""
    found: list[tuple[str, Text, list[str]]] = []
    for check in checks:
        cause = french.failure(check.error or "")
        name = _check_texts(check.check).name
        for target, other, names in found:
            if (target, other) == (check.target, cause):
                names.append(name)
                break
        else:
            found.append((check.target, cause, [name]))
    return [
        Seen(
            printable(target),
            [*cause, *french.spans(f". Non contrôlé : {french.enumerate_words(names)}.")],
        )
        for target, cause, names in found
    ]


def _in_order(state: State) -> list[Text]:
    """One sentence for each kind of check that found nothing at all, anywhere."""
    without_mail = {
        finding.target
        for check in state.checks
        for finding in check.findings
        if finding.check_id == "email.mx.none"
    }
    result = []
    for name, texts in CHECK_TEXTS.items():
        checks = [
            check
            for check in state.checks
            if check.check == name and not (name in _NEED_MAIL and check.target in without_mail)
        ]
        clean = all(check.error is None and not check.findings for check in checks)
        if checks and clean and texts.in_order is not None:
            result.append(french.spans(texts.in_order))
    return result


def _changes(since: State, now: State) -> Changes:
    """What the letter says about the changes. The minor ones are left out."""
    past = Past(
        since.run_at,
        frozenset(),
        {(c.check, c.target): c.findings for c in since.checks if c.seen_at is not None},
    )
    current = [
        CheckOutcome.completed(c.check, c.target, c.findings)
        for c in now.checks
        if c.seen_at is not None
    ]
    titles: dict[ChangeKind, list[Text]] = {kind: [] for kind in ChangeKind}
    for change in compare(past, current).changes:
        worst = max(change.finding.severity, change.previous or Severity.INFO)
        entry = CATALOG.get(change.finding.check_id)
        if worst < Severity.MEDIUM or entry is None:
            continue
        title = french.spans(entry.title)
        if title not in titles[change.kind]:
            titles[change.kind].append(title)
    return Changes(
        since=_day(since.run_at),
        fixed=titles[ChangeKind.FIXED],
        better=titles[ChangeKind.IMPROVED],
        worse=titles[ChangeKind.WORSENED],
        new=titles[ChangeKind.NEW],
    )


def _check_texts(name: str) -> CheckTexts:
    return CHECK_TEXTS.get(name) or CheckTexts(name=printable(name) or "?")


def _unique(names: Iterable[str]) -> list[str]:
    return [printable(name) for name in dict.fromkeys(names)]


def _own(text: str) -> str:
    """A line written by the operator."""
    return printable(text).replace("'", "’")


def _day(moment: datetime) -> str:
    return french.long_date(moment.astimezone(_ZONE).date())
