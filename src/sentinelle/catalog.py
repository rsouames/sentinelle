"""The catalogue of findings: default severity and French texts, stored in ``catalog.yaml``."""

from importlib import resources
from typing import Annotated, Any

import yaml
from pydantic import BeforeValidator, Field

from sentinelle.config import StrictModel
from sentinelle.models import Finding, Severity


class CatalogEntry(StrictModel):
    severity: Annotated[Severity, BeforeValidator(lambda name: Severity[str(name).upper()])]
    title: str = Field(min_length=1)
    explanation: str = Field(min_length=1)  # for a non-technical reader
    observed: str = Field(min_length=1)  # what was seen, for the IT provider
    fix: str = Field(min_length=1)  # for the IT provider


def _load() -> dict[str, CatalogEntry]:
    text = (resources.files("sentinelle.data") / "catalog.yaml").read_text("utf-8")
    return {
        check_id: CatalogEntry.model_validate(entry)
        for check_id, entry in yaml.safe_load(text).items()
    }


CATALOG = _load()


def make_finding(
    check_id: str, target: str, *, severity: Severity | None = None, **evidence: Any
) -> Finding:
    """Create a finding with its catalogued severity, unless the rule depends on the evidence."""
    entry = CATALOG[check_id]
    return Finding(check_id, target, entry.severity if severity is None else severity, evidence)
