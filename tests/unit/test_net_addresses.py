from ipaddress import ip_address

import pytest

from sentinelle.net.addresses import is_public


@pytest.mark.parametrize("ip", ["8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8"])
def test_public_addresses(ip: str) -> None:
    assert is_public(ip_address(ip))


@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.5",
        "127.0.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "ff0e::1",
        "::ffff:10.0.0.5",
        "::10.0.0.5",  # IPv4-compatible
        "64:ff9b::10.0.0.5",  # NAT64
        "2002:a00:5::1",  # 6to4
        "2001:0:a00:5::",  # Teredo
        "fec0::1",  # site-local
    ],
)
def test_private_special_and_ipv4_embedding_addresses_are_not_public(ip: str) -> None:
    assert not is_public(ip_address(ip))
