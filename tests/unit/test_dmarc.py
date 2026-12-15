import pytest

from sentinelle.checks.dmarc import DmarcSyntaxError, is_dmarc, parse_dmarc


def test_recognises_dmarc_records() -> None:
    assert is_dmarc("v=DMARC1; p=none")
    assert is_dmarc("v = DMARC1 ;p=none")
    assert not is_dmarc("v=spf1 -all")
    assert not is_dmarc("v=DMARC12; p=none")


def test_parses_every_tag_we_use() -> None:
    record = parse_dmarc("v=DMARC1; p=Reject; sp=none; pct=50; rua=mailto:a@x.ch, mailto:b@x.ch;")
    assert record.policy == "reject"
    assert record.subdomain_policy == "none"
    assert record.pct == 50
    assert record.rua == ("mailto:a@x.ch", "mailto:b@x.ch")


def test_applies_the_defaults_of_the_standard() -> None:
    record = parse_dmarc("v=DMARC1; p=quarantine")
    assert record.subdomain_policy == "quarantine"
    assert record.pct == 100
    assert record.rua == ()


@pytest.mark.parametrize(
    "text",
    [
        "v=DMARC1",
        "v=DMARC1; p=block",
        "v=DMARC1; p=none; sp=maybe",
        "v=DMARC1; p=none; pct=150",
        "v=DMARC1; p=none; pct=half",
        "v=DMARC1; p=none; garbage",
        "v=DMARC1; p=none; p=reject",
    ],
)
def test_rejects_invalid_records(text: str) -> None:
    with pytest.raises(DmarcSyntaxError):
        parse_dmarc(text)
