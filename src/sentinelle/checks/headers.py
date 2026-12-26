"""Reading of the security headers of a web page, the way browsers do. No I/O."""

import re
from collections.abc import Iterable
from html.parser import HTMLParser

type Policy = dict[str, list[str]]  # one CSP: the sources of each directive

_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
_ANY_SITE = {"*", "http:", "https:", "http://*", "https://*"}


class _MetaTags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "meta":
            # Reversed: of two attributes with the same name, browsers keep the first.
            self.found.append({name: value or "" for name, value in reversed(attrs)})

    def parse_marked_section(self, i: int, report: int = 1) -> int:
        """Skip "<![...>" as browsers do. The library raises AssertionError on unknown ones."""
        return self.parse_bogus_comment(i)


def meta_contents(page: str, attribute: str, value: str) -> tuple[str, ...]:
    """``content`` of the ``<meta>`` tags whose attribute has this value."""
    parser = _MetaTags()
    parser.feed(page)
    return tuple(
        tag.get("content", "")
        for tag in parser.found
        if tag.get(attribute, "").strip().lower() == value
    )


def _items(values: Iterable[str]) -> list[str]:
    """Elements of a comma-separated header, which may also be sent several times."""
    return [item.strip().lower() for value in values for item in value.split(",")]


def hsts_max_age(values: tuple[str, ...]) -> int:
    """Duration of the HTTPS-only rule in seconds; 0 if there is none (RFC 6797)."""
    ages = [
        value.strip()
        for name, _, value in (item.partition("=") for item in "".join(values[:1]).split(";"))
        if name.strip().lower() == "max-age"
    ]
    if len(ages) != 1:
        return 0
    match = re.fullmatch(r'("?)([0-9]+)\1', ages[0])
    return int(match[2][:18]) if match else 0


def parse_csp(values: Iterable[str]) -> list[Policy]:
    """The policies in force. Browsers apply all of them."""
    policies = []
    for text in _items(values):
        policy: Policy = {}
        for directive in text.split(";"):
            if words := directive.split():
                policy.setdefault(words[0], words[1:])
        policies.append(policy)
    return policies


def restricts_scripts(policies: Iterable[Policy]) -> bool:
    return any("script-src" in policy or "default-src" in policy for policy in policies)


def limits_framing(policies: Iterable[Policy], x_frame_options: Iterable[str]) -> bool:
    ancestors = [policy["frame-ancestors"] for policy in policies if "frame-ancestors" in policy]
    if ancestors:  # then browsers ignore X-Frame-Options
        return any(_ANY_SITE.isdisjoint(sources) for sources in ancestors)
    return not {"deny", "sameorigin"}.isdisjoint(_items(x_frame_options))


def is_nosniff(values: Iterable[str]) -> bool:
    return _items(values)[:1] == ["nosniff"]


def limits_referrer(values: Iterable[str]) -> bool:
    known = [item for item in _items(values) if item in _REFERRER_POLICIES]
    return bool(known) and known[-1] != "unsafe-url"
