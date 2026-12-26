import pytest

from sentinelle.checks.certificate import read_certificate
from tests.certificates import Leaf


def test_reads_names_and_dates() -> None:
    leaf = Leaf(names=("a.ch", "WWW.a.ch"))
    certificate = read_certificate(leaf.der)
    assert certificate.names == ("a.ch", "www.a.ch")
    assert certificate.not_before == leaf.certificate.not_valid_before_utc
    assert certificate.not_after == leaf.certificate.not_valid_after_utc


@pytest.mark.parametrize(
    ("names", "host", "covered"),
    [
        (("a.ch",), "a.ch", True),
        (("a.ch",), "www.a.ch", False),
        (("*.a.ch",), "www.a.ch", True),
        (("*.a.ch",), "a.ch", False),
        (("*.a.ch",), "x.www.a.ch", False),
        (("b.ch", "a.ch"), "a.ch", True),
        ((), "a.ch", False),
    ],
)
def test_covers_exact_names_and_one_label_wildcards(
    names: tuple[str, ...], host: str, covered: bool
) -> None:
    assert read_certificate(Leaf(names=names).der).covers(host) is covered


@pytest.mark.parametrize("der", [b"", b"nonsense", Leaf().der[:-40]])
def test_an_unreadable_certificate_is_a_value_error(der: bytes) -> None:
    with pytest.raises(ValueError, match="certificate"):
        read_certificate(der)


def test_a_repeated_extension_is_a_value_error() -> None:
    # Two extensions of the same kind: rewrite the id of basicConstraints into subjectAltName.
    der = Leaf().der
    basic, san = b"\x06\x03\x55\x1d\x13", b"\x06\x03\x55\x1d\x11"
    assert der.count(basic) == der.count(san) == 1
    with pytest.raises(ValueError, match="certificate"):
        read_certificate(der.replace(basic, san))


def test_an_impossible_version_is_a_value_error() -> None:
    der = Leaf().der
    version_3 = b"\xa0\x03\x02\x01\x02"
    assert version_3 in der
    with pytest.raises(ValueError, match="certificate"):
        read_certificate(der.replace(version_3, b"\xa0\x03\x02\x01\x09", 1))


def test_odd_certificates_do_not_print_warnings() -> None:
    # The library warns about a negative serial number, and cron would mail that warning.
    leaf = Leaf()
    serial = leaf.certificate.serial_number
    encoded = serial.to_bytes(serial.bit_length() // 8 + 1)
    der = leaf.der.replace(encoded, b"\x80" + encoded[1:], 1)
    assert der != leaf.der
    assert read_certificate(der).names == ("a.ch",)  # pytest turns any warning into an error
