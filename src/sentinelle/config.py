"""Loading and validation of the organisation file (``orgs.yaml``)."""

import re
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Annotated, Any

import idna
import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


class ConfigError(Exception):
    """A configuration file is missing or invalid. The message is meant for the operator."""


def normalise_domain(value: str) -> str:
    """Return the lowercase ASCII (IDNA) form of a domain name, or raise ``ValueError``."""
    try:
        ascii_name = idna.encode(value.strip().rstrip("."), uts46=True).decode("ascii")
    except idna.IDNAError as exc:
        raise ValueError(f"invalid domain name {value!r}: {exc}") from exc
    labels = ascii_name.split(".")
    if len(labels) < 2 or labels[-1].isdigit() or not all(map(_LABEL.fullmatch, labels)):
        raise ValueError(f"invalid domain name {value!r}")
    return ascii_name


DomainName = Annotated[str, AfterValidator(normalise_domain)]


class StrictModel(BaseModel):
    """Immutable model that rejects unknown keys, so that a typo never passes silently."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class Organisation(StrictModel):
    """A monitored organisation."""

    slug: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    name: str = Field(min_length=1)
    domains: tuple[DomainName, ...] = Field(min_length=1)
    web_hosts: tuple[DomainName, ...] = ()
    ips: tuple[IPv4Address | IPv6Address, ...] = ()
    contact_email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    consent_ref: str | None = None


def read_yaml(path: Path) -> Any:
    """Read a YAML file, turning every failure into a ``ConfigError`` that names the file."""
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def load_organisations(path: Path) -> tuple[Organisation, ...]:
    """Load every organisation from ``path``."""
    data = read_yaml(path)
    if not isinstance(data, list) or not data:
        raise ConfigError(f"{path}: expected a non-empty list of organisations")
    try:
        organisations = tuple(Organisation.model_validate(item) for item in data)
    except ValidationError as exc:
        raise ConfigError(f"{path}: {exc}") from exc
    seen: set[str] = set()
    for organisation in organisations:
        if organisation.slug in seen:
            raise ConfigError(f"{path}: duplicate slug {organisation.slug!r}")
        seen.add(organisation.slug)
    return organisations
