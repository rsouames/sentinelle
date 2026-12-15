"""DMARC record parsing (RFC 7489). No I/O."""

import re
from dataclasses import dataclass

from sentinelle.checks.tags import parse_tags

POLICIES = ("none", "quarantine", "reject")  # from weakest to strongest


class DmarcSyntaxError(ValueError):
    """Receivers would ignore this record."""


@dataclass(frozen=True)
class DmarcRecord:
    policy: str
    subdomain_policy: str
    pct: int
    rua: tuple[str, ...]


def is_dmarc(text: str) -> bool:
    return re.match(r"v\s*=\s*DMARC1\s*(;|$)", text) is not None


def parse_dmarc(text: str) -> DmarcRecord:
    """Parse one DMARC record, or raise ``DmarcSyntaxError``."""
    try:
        tags = parse_tags(text)
    except ValueError as exc:
        raise DmarcSyntaxError(str(exc)) from exc
    policy = tags.get("p", "").lower()
    subdomain_policy = tags.get("sp", policy).lower()
    for value in (policy, subdomain_policy):
        if value not in POLICIES:
            raise DmarcSyntaxError(f"missing or unknown policy {value!r}")
    pct = tags.get("pct", "100")
    if not re.fullmatch(r"\d{1,3}", pct, re.ASCII) or int(pct) > 100:
        raise DmarcSyntaxError(f"invalid pct {pct!r}")
    rua = tuple(uri.strip() for uri in tags.get("rua", "").split(",") if uri.strip())
    return DmarcRecord(policy, subdomain_policy, int(pct), rua)
