from datetime import date

import pytest

from sentinelle import french
from sentinelle.french import Span, plain


def test_our_sentences_get_french_typography() -> None:
    assert french.spans("L'adresse : oui ; non ?") == [
        Span("L’adresse\u00a0: oui\u00a0; non\u00a0?")
    ]


def test_quoted_technical_values_are_left_exactly_as_they_are() -> None:
    assert french.spans("Envoyer « frame-ancestors 'self' ; x : y » aussi.") == [
        Span("Envoyer «\u00a0"),
        Span("frame-ancestors 'self' ; x : y", value=True),
        Span("\u00a0» aussi."),
    ]


def test_dates_are_written_in_full() -> None:
    assert french.long_date(date(2027, 1, 1)) == "1er janvier 2027"
    assert french.long_date(date(2027, 8, 14)) == "14 août 2027"


def test_enumerations() -> None:
    assert french.enumerate_words(["a"]) == "a"
    assert french.enumerate_words(["a", "b", "c"]) == "a, b et c"


def fill(template: str, **evidence: object) -> str:
    return plain(french.fill(template, evidence))


def test_evidence_is_formatted_for_the_reader() -> None:
    assert fill("expire le {expires_on}", expires_on="2027-01-14") == "expire le 14 janvier 2027"
    assert fill("dure {max_age}", max_age=86400 * 30) == "dure 30 jours"
    assert fill("dure {max_age}", max_age=60) == "dure moins d’un jour"
    assert fill("en {version}", version="TLSv1") == "en TLS 1.0"
    assert fill("en {version}", version="TLSv1.1") == "en TLS 1.1"
    assert fill("noms : {names}", names=["a.ch", "b.ch"]) == (
        "noms\u00a0: «\u00a0a.ch\u00a0» et «\u00a0b.ch\u00a0»"
    )
    assert fill("noms : {names}", names=[]) == "noms\u00a0: aucun"


def test_a_value_from_a_server_is_marked_and_not_corrected() -> None:
    spans = french.fill("vu : {record}", {"record": "v=spf1 'x' : {bits} ?all"})
    assert Span("v=spf1 'x' : {bits} ?all", value=True) in spans


def test_missing_or_odd_evidence_never_fails() -> None:
    assert fill("vu : {record}") == "vu\u00a0: valeur non conservée"
    assert "bientôt" in fill("{expires_on}", expires_on="bientôt")
    assert "None" in fill("{max_age}", max_age=None)
    assert "3" in fill("{names}", names=3)


def test_control_characters_are_shown_and_long_values_are_cut() -> None:
    text = fill("{record}", record="\x1b[2K\u202e" + "A" * 5000)
    assert "\\x1b[2K\\u202e" in text
    assert text.endswith("[…]")
    assert len(text) < 330


def test_a_long_list_is_cut() -> None:
    text = fill("{names}", names=[f"n{i}.ch" for i in range(500)])
    assert "490 autres" in text
    assert "n9.ch" in text
    assert "n10.ch" not in text


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("no mx line", "aucune ligne mx"),
        ("HTTP status 404", "réponse HTTP 404"),
        ("SOA is not signed", "SOA n’est pas signé"),
        ("mta-sts.a.ch does not resolve", "mta-sts.a.ch"),
        ("invalid term 'ipv4:1.2.3.4'", "terme incorrect"),
        ("certificate has expired", "le certificat a expiré"),
    ],
)
def test_known_reasons_are_translated(reason: str, expected: str) -> None:
    text = plain(french.reason(reason))
    assert expected in text
    assert "message technique" not in text


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (
            "https://a.ch/: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: x",
            "certificat",
        ),
        ("https://a.ch/: ConnectTimeout: _ssl.c:983: timed out", "pas répondu à temps"),
        ("https://a.ch/: ConnectError: [Errno 61] Connection refused", "connexion a échoué"),
        ("https://a.ch/: HTTP status 503", "réponse HTTP 503"),
        ("a.ch does not exist in the DNS", "n’existe pas"),
        (
            "https://a.ch/: redirect to https://b.ch/timed out, which is not a checked site",
            "redirige vers «\u00a0https://b.ch/timed out\u00a0»",
        ),
    ],
)
def test_common_failures_are_translated(error: str, expected: str) -> None:
    text = plain(french.failure(error))
    assert expected in text
    assert "message technique" not in text


def test_an_unknown_failure_is_quoted() -> None:
    assert "message technique" in plain(french.failure("internal error: KeyError"))


def test_an_unknown_reason_is_quoted_as_a_technical_message() -> None:
    assert plain(french.reason("weird: thing")) == (
        "message technique\u00a0: «\u00a0weird: thing\u00a0»"
    )
