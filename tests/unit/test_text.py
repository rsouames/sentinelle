import pytest

from sentinelle.text import printable


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("Delémont, « été »", "Delémont, « été »"),
        ("\x1b[2Kgone", "\\x1b[2Kgone"),
        ("a\nb\rc", "a\\nb\\rc"),
        ("\x9b31m", "\\x9b31m"),
        ("a\u202eb", "a\\u202eb"),  # reverses the direction of the text
        ("a\u2028b", "a\\u2028b"),
    ],
)
def test_control_characters_are_shown_as_escapes(raw: str, shown: str) -> None:
    assert printable(raw) == shown


def test_line_breaks_can_be_kept_for_our_own_multiline_messages() -> None:
    assert printable("a\n\x1bb", keep_newlines=True) == "a\n\\x1bb"
