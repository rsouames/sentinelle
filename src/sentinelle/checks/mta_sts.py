"""MTA-STS policy parsing (RFC 8461). No I/O."""

import re
from dataclasses import dataclass

MODES = ("enforce", "testing", "none")


@dataclass(frozen=True)
class MtaStsPolicy:
    mode: str
    mx_patterns: tuple[str, ...]

    def covers(self, host: str) -> bool:
        """Whether a mail host matches the policy. ``*`` stands for exactly one label."""
        parent = host.partition(".")[2]
        return any(
            parent == pattern[2:] if pattern.startswith("*.") else host == pattern
            for pattern in self.mx_patterns
        )


def parse_mta_sts_policy(text: str) -> MtaStsPolicy:
    """Parse a policy file, or raise ``ValueError``."""
    fields: dict[str, str] = {}
    patterns: list[str] = []
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if not separator:
            continue
        key, value = key.strip(), value.strip()
        if key == "mx":
            patterns.append(value.lower().rstrip("."))
        else:
            fields.setdefault(key, value)
    if fields.get("version") != "STSv1":
        raise ValueError("missing or unknown version")
    if fields.get("mode") not in MODES:
        raise ValueError("missing or unknown mode")
    if not re.fullmatch(r"[0-9]+", fields.get("max_age", "")):
        raise ValueError("missing or invalid max_age")
    if not patterns and fields["mode"] != "none":
        raise ValueError("no mx line")
    return MtaStsPolicy(fields["mode"], tuple(patterns))
