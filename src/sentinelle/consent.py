"""Consent records and the guard that every active check must go through.

Scanning a system without the owner's permission may be a criminal offence. The rule is therefore
enforced here rather than left to the caller: the only way to obtain an ``AuthorizedTarget`` is
``ScopeGuard.authorize``, and the TCP probe accepts nothing else.
"""

from collections.abc import Callable, Iterable
from datetime import date, datetime
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from pathlib import Path
from typing import Literal, Self
from zoneinfo import ZoneInfo

from pydantic import Field, ValidationError, field_validator, model_validator

from sentinelle.config import ConfigError, Organisation, StrictModel, read_yaml

type IPAddress = IPv4Address | IPv6Address
type IPNetwork = IPv4Network | IPv6Network

# The agreed, fixed list. The industrial ports (102, 502, 2404, 20000) are only ever checked for
# open/closed.
ALLOWED_PORTS = frozenset(
    {21, 23, 102, 445, 502, 1433, 2404, 3306, 3389, 5432, 5900, 8080, 8443, 20000}
)

# Widest network accepted in a consent record, to catch typos such as /8 instead of /28.
_MIN_PREFIX = {4: 24, 6: 120}

_GUARD_KEY = object()


class ConsentError(Exception):
    """An active check was refused."""


class Signatory(StrictModel):
    name: str = Field(min_length=1)
    role: str = Field(min_length=1)


class ConsentScope(StrictModel):
    checks: frozenset[Literal["ports"]]
    ips: tuple[IPv4Network | IPv6Network, ...] = Field(min_length=1)
    allow_private: bool = False

    @field_validator("ips")
    @classmethod
    def _reject_broad_networks(cls, networks: tuple[IPNetwork, ...]) -> tuple[IPNetwork, ...]:
        for network in networks:
            if network.prefixlen < _MIN_PREFIX[network.version]:
                raise ValueError(f"{network} is too broad for a consent scope")
        return networks


class ConsentRecord(StrictModel):
    """A signed authorisation. The signed document itself is kept offline, by its hash."""

    id: str = Field(min_length=1)
    client_name: str = Field(min_length=1)
    signatory: Signatory
    signed_on: date
    valid_from: date
    expires_on: date
    scope: ConsentScope
    document_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _check_dates(self) -> Self:
        if self.signed_on > self.valid_from:
            raise ValueError("signed_on must not be later than valid_from")
        if self.expires_on < self.valid_from:
            raise ValueError("expires_on must not be earlier than valid_from")
        return self


class ConsentRegistry:
    """Every known consent record, by id."""

    def __init__(self, records: Iterable[ConsentRecord] = ()) -> None:
        self._records: dict[str, ConsentRecord] = {}
        for record in records:
            if record.id in self._records:
                raise ConfigError(f"duplicate consent id {record.id!r}")
            self._records[record.id] = record

    def get(self, consent_id: str) -> ConsentRecord | None:
        return self._records.get(consent_id)


def load_consents(directory: Path) -> ConsentRegistry:
    """Load every ``*.yaml`` consent record of a directory. No directory means no consent."""
    records = []
    for path in sorted(directory.glob("*.yaml")):
        try:
            records.append(ConsentRecord.model_validate(read_yaml(path)))
        except ValidationError as exc:
            raise ConfigError(f"{path}: {exc}") from exc
    return ConsentRegistry(records)


class AuthorizedTarget:
    """An address and port that ``ScopeGuard`` has approved. Cannot be created directly."""

    __slots__ = ("consent_id", "ip", "port")

    def __init__(self, ip: IPAddress, port: int, consent_id: str, *, _key: object = None) -> None:
        if _key is not _GUARD_KEY:
            raise ConsentError("AuthorizedTarget can only be created by ScopeGuard.authorize")
        self.ip = ip
        self.port = port
        self.consent_id = consent_id


def _today_in_switzerland() -> date:
    return datetime.now(ZoneInfo("Europe/Zurich")).date()


class ScopeGuard:
    """Decides whether one organisation's targets may be actively checked."""

    def __init__(
        self,
        organisation: Organisation,
        registry: ConsentRegistry,
        *,
        today: Callable[[], date] = _today_in_switzerland,
    ) -> None:
        self._organisation = organisation
        self._registry = registry
        self._today = today

    def require_consent(self) -> ConsentRecord:
        """Return the consent in force for port checks, or raise ``ConsentError``."""
        org = self._organisation
        if org.consent_ref is None:
            raise ConsentError(f"{org.slug}: no consent on file")
        record = self._registry.get(org.consent_ref)
        if record is None:
            raise ConsentError(f"{org.slug}: consent {org.consent_ref!r} not found")
        if record.client_name != org.name:
            raise ConsentError(
                f"{org.slug}: consent {record.id} was signed by {record.client_name!r}, "
                f"not by {org.name!r}"
            )
        today = self._today()
        if today < record.valid_from:
            raise ConsentError(
                f"{org.slug}: consent {record.id} is not valid before {record.valid_from}"
            )
        if today > record.expires_on:
            raise ConsentError(f"{org.slug}: consent {record.id} expired on {record.expires_on}")
        if "ports" not in record.scope.checks:
            raise ConsentError(f"{org.slug}: consent {record.id} does not cover ports")
        return record

    def check_address(self, host: str) -> IPAddress:
        """Return the address if the consent in force covers it, or raise ``ConsentError``."""
        return self._require_in_scope(self.require_consent(), host)

    @staticmethod
    def _require_in_scope(record: ConsentRecord, host: str) -> IPAddress:
        try:
            ip = ip_address(host)
        except ValueError as exc:
            raise ConsentError(f"{host!r} is not an IP address") from exc
        if isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not record.scope.allow_private and (not ip.is_global or ip.is_multicast):
            raise ConsentError(f"{ip} is not a public address")
        if not any(ip in network for network in record.scope.ips):
            raise ConsentError(f"{ip} is outside the scope of consent {record.id}")
        return ip

    def authorize(self, host: str, port: int) -> AuthorizedTarget:
        """Approve one connection attempt, or raise ``ConsentError``.

        Call it right before each connection, so that a consent expiring mid-run is honoured.
        """
        record = self.require_consent()
        ip = self._require_in_scope(record, host)
        if port not in ALLOWED_PORTS:
            raise ConsentError(f"port {port} is not on the fixed list of ports")
        return AuthorizedTarget(ip, port, record.id, _key=_GUARD_KEY)
