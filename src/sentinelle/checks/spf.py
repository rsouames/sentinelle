"""SPF parsing and evaluation (RFC 7208). No I/O: the caller provides the DNS lookup."""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, collapse_addresses

MAX_LOOKUPS = 10
# Counting stops here, so that include loops and hostile records terminate.
_COUNT_CEILING = 30
# From this many addresses on (an IPv4 /8, an IPv6 /20), a list no longer restricts anything. The
# largest mail providers stay far below.
_WIDE_PREFIX = {4: 8, 6: 20}
_MAX_TERMS_SHOWN = 10

_MODIFIER = re.compile(r"([a-z][a-z0-9._-]*)=(.*)", re.IGNORECASE)
_MECHANISM = re.compile(r"([+\-~?]?)([a-z][a-z0-9._-]*)(?:(:)([^/].*|)|(/.*))?", re.IGNORECASE)
_DUAL_CIDR = re.compile(r"(?P<name>[^/]*)(?:/(?P<v4>[0-9]{1,2}))?(?://(?P<v6>[0-9]{1,3}))?")
_NETWORK = {
    "ip4": re.compile(r"[0-9.]+(/[0-9]{1,2})?"),
    "ip6": re.compile(r"[0-9a-f:.]+(/[0-9]{1,3})?", re.IGNORECASE),
}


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
    too_permissive: tuple[str, ...] = ()  # terms that authorise a large part of the internet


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
    if match is None or not re.fullmatch(r"[\x21-\x7e]+", term):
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
    if not _NETWORK[name].fullmatch(value):  # Python also accepts netmasks and zone ids
        return False
    try:
        if name == "ip4":
            IPv4Network(value, strict=False)
        else:
            IPv6Network(value, strict=False)
    except ValueError:
        return False
    return True


def _has_wide_cidr(value: str) -> bool:
    """Whether the ``/n//m`` suffix of an ``a`` or ``mx`` mechanism covers a huge range."""
    match = _DUAL_CIDR.fullmatch(value)
    return match is not None and (
        int(match["v4"] or 32) <= _WIDE_PREFIX[4] or int(match["v6"] or 128) <= _WIDE_PREFIX[6]
    )


def _wide_ranges[N: (IPv4Network, IPv6Network)](networks: list[N]) -> list[str]:
    """The merged ranges if together they are too wide, so that splitting a range hides nothing."""
    merged = sorted(collapse_addresses(networks), key=lambda network: network.prefixlen)
    if not merged:
        return []
    limit = 1 << (merged[0].max_prefixlen - _WIDE_PREFIX[merged[0].version])
    if sum(network.num_addresses for network in merged) < limit:
        return []
    return [f"ip{network.version}:{network}" for network in merged[:_MAX_TERMS_SHOWN]]


def evaluate_spf(record: SpfRecord, fetch: Callable[[str], Sequence[str]]) -> SpfEvaluation:
    """Follow includes and redirects, counting DNS lookups the way a receiver does.

    ``fetch`` returns the TXT records of a name. Exceptions it raises are propagated, because an
    unreachable include says nothing about the quality of the record.
    """
    lookups = 0
    problems: list[str] = []
    permissive: list[str] = []
    ipv4: list[IPv4Network] = []
    ipv6: list[IPv6Network] = []

    def follow(name: str, authorises: bool) -> str | None:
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
        return walk(nested, authorises)

    def note_wide(mechanism: Mechanism) -> None:
        if mechanism.name == "ip4":
            ipv4.append(IPv4Network(mechanism.value, strict=False))
        elif mechanism.name == "ip6":
            ipv6.append(IPv6Network(mechanism.value, strict=False))
        elif mechanism.name in {"a", "mx"} and _has_wide_cidr(mechanism.value):
            separator = "" if mechanism.value.startswith("/") else ":"
            permissive.append(f"{mechanism.name}{separator}{mechanism.value}")

    def walk(current: SpfRecord, authorises: bool) -> str | None:
        nonlocal lookups
        for mechanism in current.mechanisms:
            if mechanism.name == "all":
                return mechanism.qualifier
            passes = authorises and mechanism.qualifier == "+"
            if passes:
                note_wide(mechanism)
            if mechanism.name in {"include", "a", "mx", "ptr", "exists"}:
                if lookups >= _COUNT_CEILING:
                    return None
                lookups += 1
                # An include matches every sender that the included record lets pass.
                if (
                    mechanism.name == "include"
                    and follow(mechanism.value, passes) == "+"
                    and passes
                ):
                    permissive.append(f"include:{mechanism.value}")
        if current.redirect is not None and lookups < _COUNT_CEILING:
            lookups += 1
            return follow(current.redirect, authorises)
        return None

    qualifier = walk(record, True)
    wide = dict.fromkeys(permissive + _wide_ranges(ipv4) + _wide_ranges(ipv6))
    return SpfEvaluation(lookups, qualifier, tuple(problems), tuple(wide))
