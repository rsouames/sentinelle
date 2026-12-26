"""Safe display of text that comes from the systems being checked."""

import unicodedata


def printable(text: str, *, keep_newlines: bool = False) -> str:
    """Show control characters as escapes, so that they cannot erase or forge terminal output."""
    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if _is_control(char) and not (keep_newlines and char == "\n")
        else char
        for char in text
    )


def _is_control(char: str) -> bool:
    # C*: control, format (e.g. text direction) and unassigned. Zl, Zp: line separators.
    category = unicodedata.category(char)
    return category.startswith("C") or category in {"Zl", "Zp"}
