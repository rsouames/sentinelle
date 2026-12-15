"""The ``tag=value; tag=value`` syntax shared by DMARC, DKIM, MTA-STS and TLS-RPT records."""


def parse_tags(text: str) -> dict[str, str]:
    """Parse a tag list. Names are lowercased; malformed or repeated tags raise ``ValueError``."""
    tags: dict[str, str] = {}
    for part in text.split(";"):
        if not part.strip():
            continue
        name, separator, value = part.partition("=")
        name = name.strip().lower()
        if not separator or not name:
            raise ValueError(f"malformed tag {part.strip()!r}")
        if name in tags:
            raise ValueError(f"repeated tag {name!r}")
        tags[name] = value.strip()
    return tags
