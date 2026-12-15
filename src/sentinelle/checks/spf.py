"""SPF parsing and evaluation (RFC 7208). No I/O: the caller provides the DNS lookup."""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network

MAX_LOOKUPS = 10
# Counting stops here, so that include loops and hostile records terminate.
_COUNT_CEILING = 30

_MODIFIER = re.compile(r"([a-z][a-z0-9._-]*)=(.*)", re.IGNORECASE)
_MECHANISM = re.compile(r"([+\-~?]?)([a-z][a-z0-9._-]*)(?:(:)([^/].*|)|(/.*))?", re.IGNORECASE)
_DUAL_CIDR = re.compile(r"(?P<name>[^/]*)(?:/(?P<v4>\d{1,2}))?(?://(?P<v6>\d{1,3}))?")


class SpfSyntaxError(ValueError):
    """The record breaks the SPF grammar, so receivers treat it as a permanent error."""


@dataclass(frozen=True)
class Mechanism:
    qualifier: str
    name: str
    value: str


@dataclass(frozen=True)
class SpfRecord:
    mechanisms: tuple[Mechanism, ...]
    redirect: str | None = None


@dataclass(frozen=True)
class SpfEvaluation:
    """What a receiver ends up with once includes and redirects are followed."""

    lookups: int
    all_qualifier: str | None  # "+", "-", "~", "?" or None when nothing matches everything
    problems: tuple[str, ...]  # names that should hold a valid SPF record but do not


def is_spf(text: str) -> bool:
    return re.match(r"v=spf1(\s|$)", text, re.IGNORECASE) is not None


def parse_spf(text: str) -> SpfRecord:
    """Parse one SPF record, or raise ``SpfSyntaxError`` naming the offending term."""
    if not is_spf(text):
        raise SpfSyntaxError("the record does not start with v=spf1")
    mechanisms: list[Mechanism] = []
    modifiers: dict[str, str] = {}
    for term in text.split()[1:]:
        if modifier := _MODIFIER.fullmatch(term):
            name = modifier[1].lower()
            if name in {"redirect", "exp"}:
                if name in modifiers or not modifier[2]:
                    raise SpfSyntaxError(f"invalid or repeated modifier {term!r}")
                modifiers[name] = modifier[2]
        else:
            mechanisms.append(_parse_mechanism(term))
    return SpfRecord(tuple(mechanisms), modifiers.get("redirect"))


def _parse_mechanism(term: str) -> Mechanism:
    match = _MECHANISM.fullmatch(term)
    if match is None:
        raise SpfSyntaxError(f"invalid term {term!r}")
    qualifier, name, colon, argument, cidr = match.groups()
    name = name.lower()
    value = argument or cidr or ""
    if colon and not argument:
        raise SpfSyntaxError(f"missing value in {term!r}")
    match name:
        case "all":
            valid = not value
        case "include" | "exists":
            valid = bool(argument)
        case "ptr":
            valid = cidr is None
        case "a" | "mx":
            valid = _is_valid_dual_cidr(value)
        case "ip4" | "ip6":
            valid = _is_valid_network(name, argument or "")
        case _:
            valid = False
    if not valid:
        raise SpfSyntaxError(f"invalid term {term!r}")
    return Mechanism(qualifier or "+", name, value)


def _is_valid_dual_cidr(value: str) -> bool:
    match = _DUAL_CIDR.fullmatch(value)
    if match is None:
        return False
    return int(match["v4"] or 0) <= 32 and int(match["v6"] or 0) <= 128


def _is_valid_network(name: str, value: str) -> bool:
    try:
        if name == "ip4":
            IPv4Network(value, strict=False)
        else:
            IPv6Network(value, strict=False)
    except ValueError:
        return False
    return True


def evaluate_spf(record: SpfRecord, fetch: Callable[[str], Sequence[str]]) -> SpfEvaluation:
    """Follow includes and redirects, counting DNS lookups the way a receiver does.

    ``fetch`` returns the TXT records of a name. Exceptions it raises are propagated, because an
    unreachable include says nothing about the quality of the record.
    """
    lookups = 0
    problems: list[str] = []

    def follow(name: str) -> str | None:
        if "%" in name:  # macros depend on the message being received
            return None
        records = [text for text in fetch(name) if is_spf(text)]
        try:
            if len(records) != 1:
                raise SpfSyntaxError("expected exactly one SPF record")
            nested = parse_spf(records[0])
        except SpfSyntaxError:
            if name not in problems:
                problems.append(name)
            return None
        return walk(nested)

    def walk(current: SpfRecord) -> str | None:
        nonlocal lookups
        for mechanism in current.mechanisms:
            if mechanism.name == "all":
                return mechanism.qualifier
            if mechanism.name in {"include", "a", "mx", "ptr", "exists"}:
                if lookups >= _COUNT_CEILING:
                    return None
                lookups += 1
                if mechanism.name == "include":
                    follow(mechanism.value)
        if current.redirect is not None and lookups < _COUNT_CEILING:
            lookups += 1
            return follow(current.redirect)
        return None

    qualifier = walk(record)
    return SpfEvaluation(lookups, qualifier, tuple(problems))
