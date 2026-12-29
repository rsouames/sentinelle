"""French sentences for the report: typography, dates, and values that come from servers.

A text is a list of spans. A span marked as a value is technical: it is shown exactly as it is,
because the reader may copy it.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Any

from sentinelle.text import printable

_NBSP = "\u00a0"
_MAX_VALUE = 300
_MAX_ITEMS = 10
_MONTHS = (
    "janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre",
    "octobre", "novembre", "décembre",
)  # fmt: skip
_VERSIONS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1", "SSLv3": "SSL 3.0", "SSLv2": "SSL 2.0"}

# Reasons recorded by the checks. A group is a value, quoted as it is.
_REASONS = tuple(
    (re.compile(pattern, re.DOTALL), french)
    for pattern, french in (
        (r"no mx line", "aucune ligne mx"),
        (r"missing or unknown version", "version absente ou inconnue"),
        (r"missing or unknown mode", "mode absent ou inconnu"),
        (r"missing or invalid max_age", "max_age absent ou incorrect"),
        (r"several _mta-sts records", "plusieurs enregistrements _mta-sts"),
        (r"(\S+) does not resolve", "{} n'a pas d'adresse"),
        (r"HTTP status (\d+)", "réponse HTTP {}"),
        (
            r"mail hosts not listed in the policy: (.+)",
            "serveurs de messagerie absents de la politique : {}",
        ),
        (r"the record does not start with v=spf1", "l'enregistrement ne commence pas par v=spf1"),
        (r"invalid or repeated modifier (.+)", "modificateur incorrect ou répété : {}"),
        (r"invalid term (.+)", "terme incorrect : {}"),
        (r"missing value in (.+)", "valeur manquante dans {}"),
        (r"missing or unknown policy (.+)", "politique absente ou inconnue : {}"),
        (r"invalid pct (.+)", "valeur pct incorrecte : {}"),
        (r"malformed tag (.+)", "élément mal écrit : {}"),
        (r"repeated tag (.+)", "élément répété : {}"),
        (
            r"DS record at the parent but no DNSKEY in the zone",
            "un DS est publié par la zone parente, mais la zone n'a pas de DNSKEY",
        ),
        (
            r"no DNSKEY matches the DS record of the parent zone",
            "aucune DNSKEY ne correspond au DS publié par la zone parente",
        ),
        (r"(DNSKEY|SOA) is not signed", "{} n'est pas signé"),
        (r"certificate has expired", "le certificat a expiré, ou un certificat de la chaîne"),
        (r"certificate is not yet valid", "le certificat n'est pas encore valable"),
        (r"self[- ]signed certificate", "certificat autosigné"),
        (
            r"self[- ]signed certificate in certificate chain",
            "la chaîne aboutit à une autorité qui n'est pas reconnue",
        ),
        (
            r"unable to get local issuer certificate|unable to verify the first certificate",
            "autorité inconnue ou certificat intermédiaire manquant",
        ),
    )
)


# Why a check could not run. The first one that is found in the message is used.
_FAILURES = tuple(
    (re.compile(pattern, re.DOTALL), french)
    for pattern, french in (
        (
            r"redirect to (.+), which is not a checked site$",
            "l'adresse redirige vers {}, qui ne fait pas partie des sites contrôlés",
        ),
        (r"HTTP status (\d+)$", "réponse HTTP {}"),
        (r"does not exist in the DNS$", "le nom n'existe pas dans le DNS"),
        (r"CERTIFICATE_VERIFY_FAILED", "le certificat est refusé et doit être corrigé d'abord"),
        (r"[Tt]imeout|timed out", "le serveur n'a pas répondu à temps"),
        (r"ConnectError|Connection refused|ConnectionRe", "la connexion a échoué"),
    )
)


@dataclass(frozen=True)
class Span:
    text: str
    value: bool = False


type Text = list[Span]


def plain(text: Text) -> str:
    return "".join(span.text for span in text)


def spans(sentence: str) -> Text:
    """One of our own sentences. What it quotes between « » is a technical value."""
    result: Text = []
    for index, part in enumerate(re.split(r"« ([^»]*) »", sentence)):
        if index % 2:
            result += _quoted(part)
        elif part:
            result.append(Span(_typography(part)))
    return _merge(result)


def fill(sentence: str, evidence: Mapping[str, Any]) -> Text:
    """One of our own sentences, with the {names} replaced by the evidence."""
    result: Text = []
    for index, part in enumerate(re.split(r"\{(\w+)\}", sentence)):
        if index % 2 == 0:
            result += spans(part)
        elif part in evidence:
            result += _evidence(part, evidence[part])
        else:
            result.append(Span("valeur non conservée"))
    return _merge(result)


def reason(message: str) -> Text:
    """Why something was refused. Our checks and libraries say it in English."""
    for pattern, french in _REASONS:
        if match := pattern.fullmatch(message.strip()):
            return _translated(french, match)
    return _merge([Span(_typography("message technique : ")), *_quoted(message)])


def failure(message: str) -> Text:
    """Why a check could not run."""
    for pattern, french in _FAILURES:
        if match := pattern.search(message):
            return _translated(french, match)
    return reason(message)


def _translated(french: str, match: re.Match[str]) -> Text:
    before, _, after = french.partition("{}")
    if not match.groups():
        return [Span(_typography(before))]
    value = match[1].strip("'\"")
    # A name or a number reads well without quotes; anything else needs them.
    simple = re.fullmatch(r"[\w.-]{1,80}", value, re.ASCII)
    found = [Span(value, value=True)] if simple else _quoted(value)
    return _merge([Span(_typography(before)), *found, Span(_typography(after))])


def long_date(day: date) -> str:
    return f"{'1er' if day.day == 1 else day.day} {_MONTHS[day.month - 1]} {day.year}"


def enumerate_words(words: Sequence[str]) -> str:
    return " et ".join(filter(None, (", ".join(words[:-1]), words[-1])))


def _evidence(name: str, value: Any) -> Text:
    if name == "expires_on":
        try:
            return [Span(long_date(date.fromisoformat(value)))]
        except (TypeError, ValueError):
            return _quoted(value)
    if name == "max_age" and isinstance(value, int):
        days = value // 86400
        text = "moins d'un jour" if days == 0 else f"{days} jour{'s' if days > 1 else ''}"
        return [Span(_typography(text))]
    if name == "version":
        return [Span(_VERSIONS.get(str(value), printable(str(value))))]
    if isinstance(value, int) and not isinstance(value, bool):
        return [Span(str(value))]
    if not isinstance(value, list | tuple):
        return _quoted(value)
    if not value:
        return [Span("aucun")]
    items = [_quoted(item) for item in value[:_MAX_ITEMS]]
    if len(value) > _MAX_ITEMS:
        items.append([Span(f"{len(value) - _MAX_ITEMS} autres")])
    result = items[0]
    for position, item in enumerate(items[1:], start=2):
        result = [*result, Span(" et " if position == len(items) else ", "), *item]
    return result


def _quoted(value: Any) -> Text:
    text = printable(str(value))
    if len(text) <= _MAX_VALUE:
        return [Span(f"«{_NBSP}"), Span(text, value=True), Span(f"{_NBSP}»")]
    return [Span(f"«{_NBSP}"), Span(text[:_MAX_VALUE], value=True), Span(f"{_NBSP}» […]")]


def _typography(text: str) -> str:
    text = re.sub(r" ([:;?!»])", rf"{_NBSP}\1", text)
    return text.replace("'", "’")


def _merge(text: Text) -> Text:
    """Join neighbours of the same kind, so that equal texts are equal lists."""
    result: Text = []
    for span in text:
        if not span.text:
            continue
        if result and not span.value and not result[-1].value:
            result[-1] = Span(result[-1].text + span.text)
        else:
            result.append(span)
    return result
