"""Which IP addresses belong to the public internet."""

from ipaddress import IPv4Address, IPv6Address, IPv6Network

# The ipaddress module calls these "global", but they lead to an embedded IPv4 address (which may
# be private) or to an internal network.
_NOT_PUBLIC = (
    IPv6Network("::/96"),  # IPv4-compatible (deprecated)
    IPv6Network("64:ff9b::/96"),  # NAT64
    IPv6Network("2002::/16"),  # 6to4
    IPv6Network("fec0::/10"),  # site-local (deprecated)
)


def is_public(ip: IPv4Address | IPv6Address) -> bool:
    if isinstance(ip, IPv6Address):
        if ip.ipv4_mapped is not None:
            return is_public(ip.ipv4_mapped)
        if any(ip in network for network in _NOT_PUBLIC):
            return False
    return ip.is_global and not ip.is_multicast
