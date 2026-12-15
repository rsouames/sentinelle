import re
from importlib import resources

import pytest
import yaml

from sentinelle.catalog import CATALOG, make_finding
from sentinelle.models import Severity

CSF_2_0_CATEGORIES = {
    "GV.OC", "GV.RM", "GV.RR", "GV.PO", "GV.OV", "GV.SC",
    "ID.AM", "ID.RA", "ID.IM",
    "PR.AA", "PR.AT", "PR.DS", "PR.PS", "PR.IR",
    "DE.CM", "DE.AE",
    "RS.MA", "RS.AN", "RS.CO", "RS.MI",
    "RC.RP", "RC.CO",
}  # fmt: skip


def nist_text() -> str:
    return (resources.files("sentinelle.data") / "nist_csf_2_0.yaml").read_text("utf-8")


def test_make_finding_uses_the_catalogued_severity() -> None:
    finding = make_finding("email.spf.missing", "example.ch", domain="example.ch")
    assert finding.severity is Severity.HIGH
    assert finding.evidence == {"domain": "example.ch"}


def test_make_finding_accepts_an_explicit_severity() -> None:
    finding = make_finding("email.dkim.weak_key", "example.ch", severity=Severity.HIGH)
    assert finding.severity is Severity.HIGH


def test_make_finding_rejects_ids_without_a_catalogue_entry() -> None:
    with pytest.raises(KeyError):
        make_finding("email.spf.unheard_of", "example.ch")


def test_every_check_id_used_in_the_code_has_texts() -> None:
    source = "".join(
        path.read_text("utf-8")
        for path in (resources.files("sentinelle") / "checks").iterdir()
        if path.name.endswith(".py")
    )
    used = set(re.findall(r'make_finding\(\s*"([^"]+)"', source))
    assert used
    assert used == set(CATALOG)


def test_every_finding_is_mapped_to_a_real_csf_category() -> None:
    mapping = yaml.safe_load(nist_text())["mapping"]
    assert set(mapping) == set(CATALOG)
    assert {category for values in mapping.values() for category in values} <= CSF_2_0_CATEGORIES


def test_the_mapping_is_marked_as_an_unverified_draft() -> None:
    assert yaml.safe_load(nist_text())["status"] == "draft, to be verified"
