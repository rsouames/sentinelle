from pathlib import Path

import pytest

from sentinelle.config import ConfigError, Organisation, load_organisations

MINIMAL = """
- slug: commune-exemple
  name: Commune d'Exemple
  domains: [commune-exemple.ch]
  contact_email: secretariat@commune-exemple.ch
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "orgs.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def org_with_domain(domain: str) -> Organisation:
    return Organisation(slug="x", name="X", domains=(domain,), contact_email="a@example.ch")


def test_loads_a_minimal_organisation(tmp_path: Path) -> None:
    (org,) = load_organisations(write(tmp_path, MINIMAL))
    assert org.slug == "commune-exemple"
    assert org.domains == ("commune-exemple.ch",)
    assert org.ips == ()
    assert org.consent_ref is None


def test_domains_are_normalised_to_lowercase_ascii() -> None:
    assert org_with_domain("Delémont.CH.").domains == ("xn--delmont-dya.ch",)


@pytest.mark.parametrize(
    "domain", ["https://example.ch", "example.ch/path", "192.0.2.1", "localhost", "", "a b.ch"]
)
def test_rejects_values_that_are_not_domain_names(domain: str) -> None:
    with pytest.raises(ValueError, match="domain"):
        org_with_domain(domain)


def test_rejects_unknown_keys_so_typos_are_noticed(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="consent_reff"):
        load_organisations(write(tmp_path, MINIMAL + "  consent_reff: 2026-001\n"))


def test_rejects_duplicate_slugs(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="commune-exemple"):
        load_organisations(write(tmp_path, MINIMAL + MINIMAL))


@pytest.mark.parametrize("slug", ["../etc", "Commune", "a b", ""])
def test_rejects_slugs_unsafe_for_file_names(tmp_path: Path, slug: str) -> None:
    with pytest.raises(ConfigError, match="slug"):
        load_organisations(
            write(tmp_path, MINIMAL.replace("slug: commune-exemple", f"slug: '{slug}'"))
        )


@pytest.mark.parametrize("text", ["", "name: not a list", "- [unclosed"])
def test_rejects_files_that_are_not_a_list_of_organisations(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError, match=r"orgs\.yaml"):
        load_organisations(write(tmp_path, text))


def test_missing_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"orgs\.yaml"):
        load_organisations(tmp_path / "orgs.yaml")


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (MINIMAL + "  name: Autre\n", "repeated key"),
        ("- &a [x]\n- *a\n", "alias"),
        ("- 2026-13-45\n", "month"),
        ("[" * 5000, "nested"),
    ],
)
def test_rejects_yaml_that_is_ambiguous_or_hostile(tmp_path: Path, text: str, reason: str) -> None:
    with pytest.raises(ConfigError, match=reason):
        load_organisations(write(tmp_path, text))
