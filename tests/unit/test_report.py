import ast
import io
import re
from datetime import UTC, date, datetime, timedelta
from importlib import resources
from typing import Any

import pytest
from pypdf import PdfReader

from sentinelle.catalog import CATALOG, make_finding
from sentinelle.config import ConfigError, Organisation
from sentinelle.french import plain
from sentinelle.history import CheckState, State
from sentinelle.models import Finding, Severity
from sentinelle.report import CHECK_TEXTS, Report, Sender, build, render
from sentinelle.runner import DOMAIN_CHECKS, HOST_CHECKS

NOW = datetime(2026, 12, 27, 9, 0, tzinfo=UTC)
BEFORE = NOW - timedelta(days=30)
SENDER = Sender(name="Camille Exemple", lines=("camille@exemple.ch",))
ORG = Organisation(
    slug="x", name="Commune d'Exemple", domains=("a.ch",), contact_email="a@a.ch",
    attention="À l'attention du secrétariat",
)  # fmt: skip


def state(*checks: CheckState, at: datetime = NOW) -> State:
    return State(at, checks)


def seen(check: str, *findings: Finding, target: str = "a.ch", at: datetime = NOW) -> CheckState:
    return CheckState(check, target, at, findings)


def failed(check: str, *findings: Finding, at: datetime | None = None) -> CheckState:
    return CheckState(check, "a.ch", at, findings, error="web: ConnectTimeout: x")


def report(now: State, since: State | None = None, intro: str = "", org: Any = ORG) -> Report:
    return build(org, SENDER, now, since=since, intro=intro, today=date(2026, 12, 29))


def text_of(made: Report) -> str:
    pages = PdfReader(io.BytesIO(render(made))).pages
    return "\n".join(page.extract_text() for page in pages)


def flat(text: str) -> str:
    return re.sub(r"\s+", " ", text)


SPF = make_finding("email.spf.missing", "a.ch")
HSTS = make_finding("web.hsts.missing", "a.ch")
NOSNIFF = make_finding("web.headers.nosniff", "a.ch")


# --- content ------------------------------------------------------------------------------------


def test_problems_are_sorted_by_urgency_and_minor_ones_stay_in_the_notes() -> None:
    made = report(
        state(seen("web.headers", NOSNIFF), seen("web.hsts", HSTS), seen("email.spf", SPF))
    )
    assert [plain(p.title) for p in made.urgent] == [plain_title("email.spf.missing")]
    assert [plain(p.title) for p in made.later] == [plain_title("web.hsts.missing")]
    assert [plain(n.title) for n in made.notes] == [
        plain_title(i) for i in ("email.spf.missing", "web.hsts.missing", "web.headers.nosniff")
    ]


def plain_title(check_id: str) -> str:
    return CATALOG[check_id].title.replace("'", "’")


def test_the_same_problem_on_two_addresses_is_said_once() -> None:
    other = make_finding("web.hsts.missing", "www.a.ch")
    made = report(state(seen("web.hsts", HSTS), seen("web.hsts", other, target="www.a.ch")))
    assert len(made.later) == len(made.notes) == 1
    assert made.notes[0].targets == ["a.ch", "www.a.ch"]
    assert len(made.notes[0].seen) == 1  # the same observation is not repeated either


def test_the_worst_severity_decides_where_a_problem_goes() -> None:
    weak = make_finding("email.dkim.weak_key", "k1._domainkey.a.ch", bits=1024)
    worse = make_finding(
        "email.dkim.weak_key", "k2._domainkey.a.ch", severity=Severity.HIGH, bits=512
    )
    made = report(state(seen("email.dkim", weak, worse)))
    assert (len(made.urgent), len(made.later)) == (1, 0)
    assert len(made.notes[0].seen) == 2


def test_only_a_clean_check_is_in_order() -> None:
    made = report(state(seen("email.spf"), seen("dns.dnssec"), seen("web.hsts", HSTS)))
    assert [plain(s) for s in made.in_order] == [
        CHECK_TEXTS[c].in_order for c in ("email.spf", "dns.dnssec")
    ]
    mixed = report(state(seen("web.hsts", HSTS), seen("web.hsts", target="www.a.ch")))
    assert mixed.in_order == []


def test_a_check_that_failed_is_never_in_order_even_if_it_was_before() -> None:
    made = report(state(failed("email.spf", at=BEFORE), seen("dns.dnssec")))
    assert len(made.in_order) == 1
    assert "SPF" in made.not_checked
    assert "à temps" in plain(made.failures[0].text)


def test_failures_with_the_same_cause_are_told_together() -> None:
    made = report(state(failed("web.hsts"), failed("web.headers"), seen("web.tls")))
    (only,) = made.failures
    assert only.target == "a.ch"
    assert "HSTS" in plain(only.text)
    assert "réglages" in plain(only.text)


def test_a_domain_without_mail_is_not_praised_for_its_mail_settings() -> None:
    none = make_finding("email.mx.none", "a.ch")
    made = report(state(seen("email.mx", none), *(seen(c) for c in DOMAIN_CHECKS if "mx" not in c)))
    praised = {plain(s) for s in made.in_order}
    assert CHECK_TEXTS["email.dkim"].in_order not in praised
    assert CHECK_TEXTS["email.mta_sts"].in_order not in praised
    assert CHECK_TEXTS["email.tls_rpt"].in_order not in praised
    assert CHECK_TEXTS["email.spf"].in_order in praised


def test_a_known_problem_stays_in_the_letter_when_its_check_fails() -> None:
    made = report(state(failed("email.spf", SPF, at=BEFORE)))
    assert len(made.urgent) == 1
    assert "27 novembre 2026" in plain(made.notes[0].seen[0].text)
    assert "SPF" in made.not_checked


def test_what_changed_since_the_last_report() -> None:
    old = state(seen("email.spf", SPF), seen("web.hsts"), seen("web.headers", NOSNIFF), at=BEFORE)
    now = state(seen("email.spf"), seen("web.hsts", HSTS), seen("web.headers"))
    changes = report(now, since=old).changes
    assert changes is not None
    assert changes.since == "27 novembre 2026"
    assert [plain(t) for t in changes.fixed] == [plain_title("email.spf.missing")]
    assert [plain(t) for t in changes.new] == [plain_title("web.hsts.missing")]
    assert report(now).changes is None


def test_a_failed_check_is_not_a_correction() -> None:
    old = state(seen("email.spf", SPF), at=BEFORE)
    changes = report(state(failed("email.spf", SPF, at=BEFORE)), since=old).changes
    assert changes is not None
    assert (changes.fixed, changes.new) == ([], [])


def test_the_real_domain_replaces_the_placeholder() -> None:
    made = report(state(seen("email.dmarc", make_finding("email.dmarc.missing", "a.ch"))))
    assert "_dmarc.a.ch" in plain(made.notes[0].fix)
    assert "<domaine>" not in plain(made.notes[0].fix)


def test_addresses_are_named_when_there_are_several_domains() -> None:
    checks = state(seen("email.spf", SPF))
    two = ORG.model_copy(update={"domains": ("a.ch", "b.ch")})
    assert report(checks, org=two).urgent[0].where == "a.ch"


def test_the_letter_names_the_website_when_the_others_are_fine() -> None:
    fine = seen("web.hsts", target="www.a.ch")
    assert report(state(seen("web.hsts", HSTS), fine)).later[0].where == "a.ch"
    assert report(state(seen("web.hsts", HSTS))).later[0].where == ""


def test_the_subject_does_not_mention_a_website_that_does_not_exist() -> None:
    assert "site web" in report(state(seen("web.tls"))).subject
    assert "site web" not in report(state(seen("email.spf"))).subject


def test_a_finding_from_another_version_cannot_be_explained() -> None:
    with pytest.raises(ConfigError, match="sentinelle run"):
        report(state(seen("email.spf", Finding("email.spf.retired", "a.ch", Severity.HIGH))))


# --- texts --------------------------------------------------------------------------------------


def test_every_check_has_texts() -> None:
    assert set(CHECK_TEXTS) == {*DOMAIN_CHECKS, *HOST_CHECKS}


def test_observations_only_use_evidence_that_the_checks_record() -> None:
    recorded: dict[str, set[str]] = {}
    for path in (resources.files("sentinelle") / "checks").iterdir():
        if not path.name.endswith(".py"):
            continue
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "make_finding":
                assert isinstance(node.args[0], ast.Constant)
                keys = {k.arg or "**" for k in node.keywords}
                known = recorded.setdefault(str(node.args[0].value), keys)
                known &= keys  # what every call records
    for check_id, entry in CATALOG.items():
        keys = recorded[check_id]
        if "**" in keys:
            keys = keys | {"name", "record"}
        assert set(re.findall(r"\{(\w+)\}", entry.observed)) <= keys, check_id


# --- PDF ----------------------------------------------------------------------------------------


def test_the_letter_and_the_notes() -> None:
    made = report(state(seen("email.spf", SPF), seen("dns.dnssec")), intro="Un mot.\n\nDeux.")
    pages = PdfReader(io.BytesIO(render(made))).pages
    letter, notes = (flat(page.extract_text()) for page in pages)
    for expected in (
        "Camille Exemple", "camille@exemple.ch", "29 décembre 2026", "Commune d’Exemple",
        "À l’attention du secrétariat", "Bonjour,", "Un mot.", "À corriger en premier",
        "Ce qui est en ordre", "27 décembre 2026", "transférer",
    ):  # fmt: skip
        assert expected in letter
    assert "À prévoir ensuite" not in letter  # empty sections are left out
    assert "vérifier" not in letter
    assert "Notes pour le prestataire informatique" in notes


def test_a_clean_result_has_no_notes_and_says_so() -> None:
    made = report(state(seen("email.spf")))
    pages = PdfReader(io.BytesIO(render(made))).pages
    assert len(pages) == 1
    text = flat(pages[0].extract_text())
    assert "aucun problème important" in text
    assert "transférer" not in text


def test_no_font_of_this_machine_is_used() -> None:
    foreign = make_finding("email.spf.softfail", "a.ch", record="漢字 שלום")
    made = report(state(seen("email.spf", SPF, foreign), seen("web.hsts", HSTS)))
    fonts = set()
    for page in PdfReader(io.BytesIO(render(made))).pages:
        for font in page["/Resources"]["/Font"].values():  # type: ignore[index]
            fonts.add(font.get_object()["/BaseFont"].split("+")[-1].split("-")[0])
    # The second one comes with Typst, for the letters that Garamond does not have.
    assert fonts == {"EBGaramond", "LibertinusSerif"}


def test_the_same_report_gives_the_same_file() -> None:
    made = report(state(seen("email.spf", SPF)))
    assert render(made) == render(made)


def test_every_finding_fits_in_one_report() -> None:
    findings = [make_finding(check_id, "a.ch") for check_id in CATALOG]
    text = flat(text_of(report(state(seen("email.spf", *findings)))))
    for entry in CATALOG.values():
        assert entry.title[-25:].replace("'", "’") in text.replace("\u00a0", " ")


def test_the_template_never_runs_text_as_code() -> None:
    template = (resources.files("sentinelle.data") / "letter.typ").read_text("utf-8")
    assert not re.search(r"\b(eval|read|plugin|import|include)\b", template)


HOSTILE = [
    '#read("/etc/passwd")',
    "#panic() $x$ *gras* _i_ `r` <l> @r \\ // /* [ ] { }",
    "\x00\x1b[31m\u202e\ud800",
    '"}, {"value": false, "text": "x',
    "漢字 \U0001f600 é",
]


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_text_is_only_ever_text(text: str) -> None:
    found = [
        make_finding("email.spf.softfail", text, record=text),
        make_finding("web.tls.untrusted", text, reason=text),
        make_finding("web.tls.wrong_name", text, names=[text, text]),
    ]
    made = report(state(seen("email.spf", *found, target=text), failed(text)), intro=text)
    shown = text_of(made)
    if text.startswith("#read"):
        assert flat(shown).count('#read("/etc/passwd")') >= 4
    assert "root:" not in shown


def test_long_values_stay_on_the_page_and_can_be_copied() -> None:
    record = "v=spf1 " + "ip4:203.0.113.10" * 17
    made = report(
        state(seen("email.spf", make_finding("email.spf.softfail", "a.ch", record=record)))
    )
    page = PdfReader(io.BytesIO(render(made))).pages[-1]
    assert max(map(len, page.extract_text().splitlines())) < 110
    copied = re.sub(r"\s", "", page.extract_text())
    assert record[:290].replace(" ", "") in copied
