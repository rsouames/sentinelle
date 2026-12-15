import pytest

from sentinelle.checks.spf import SpfSyntaxError, evaluate_spf, is_spf, parse_spf


def evaluate(record: str, **zones: str) -> tuple[int, str | None, tuple[str, ...]]:
    """Evaluate ``record`` against zones given as ``a_example="v=spf1 ..."`` (a.example)."""
    records = {name.replace("_", "."): [text] for name, text in zones.items()}
    result = evaluate_spf(parse_spf(record), lambda name: records.get(name, []))
    return result.lookups, result.all_qualifier, result.problems


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("v=spf1 -all", True),
        ("v=spf1", True),
        ("V=SPF1 -all", True),
        ("v=spf10 -all", False),
        ("google-site-verification=abc", False),
    ],
)
def test_recognises_spf_records(text: str, expected: bool) -> None:
    assert is_spf(text) is expected


def test_parses_mechanisms_with_qualifiers_and_values() -> None:
    record = parse_spf(
        "v=spf1 ip4:192.0.2.0/24 a:mail.example.ch/24 ?include:_spf.example.net ~all"
    )
    assert [(m.qualifier, m.name, m.value) for m in record.mechanisms] == [
        ("+", "ip4", "192.0.2.0/24"),
        ("+", "a", "mail.example.ch/24"),
        ("?", "include", "_spf.example.net"),
        ("~", "all", ""),
    ]


@pytest.mark.parametrize(
    "record",
    [
        "v=spf1 a mx ptr -all",
        "v=spf1 a/24 mx/24//64 -all",
        "v=spf1 ip6:2001:db8::/32 -all",
        "v=spf1 exists:%{i}._spf.example.ch -all",
        "v=spf1 exp=explain.example.ch -all",
        "v=spf1 unknown-modifier=x -all",
        "v=spf1  mx   -all ",
        "v=spf1 MX -ALL",
    ],
)
def test_accepts_valid_records(record: str) -> None:
    assert parse_spf(record).mechanisms


@pytest.mark.parametrize(
    ("record", "culprit"),
    [
        ("v=spf1 ipv4:192.0.2.1 -all", "ipv4"),
        ("v=spf1 ip4:999.0.2.1 -all", "999"),
        ("v=spf1 ip4:2001:db8::1 -all", "ip4"),
        ("v=spf1 ip4 -all", "ip4"),
        ("v=spf1 include: -all", "include"),
        ("v=spf1 include -all", "include"),
        ("v=spf1 -all:example.ch", "all"),
        ("v=spf1 192.0.2.1 -all", "192.0.2.1"),
        ("v=spf1 redirect=a.ch redirect=b.ch", "redirect"),
        ("v=spf1 a/99 -all", "a/99"),
        ("v=spf1 - all", "-"),
    ],
)
def test_rejects_invalid_terms_and_names_them(record: str, culprit: str) -> None:
    with pytest.raises(SpfSyntaxError, match=culprit):
        parse_spf(record)


def test_counts_only_the_terms_that_need_a_dns_lookup() -> None:
    lookups, _, _ = evaluate("v=spf1 ip4:192.0.2.1 a mx ptr exists:x.ch exp=e.ch -all")
    assert lookups == 4


def test_counts_lookups_of_included_records() -> None:
    lookups, _, problems = evaluate(
        "v=spf1 include:a.example mx -all",
        a_example="v=spf1 a mx include:b.example -all",
        b_example="v=spf1 ip4:192.0.2.1 -all",
    )
    assert (lookups, problems) == (5, ())


def test_terms_after_all_are_never_evaluated() -> None:
    assert evaluate("v=spf1 -all a mx include:a.example")[0] == 0


def test_follows_redirect_for_lookups_and_for_the_final_policy() -> None:
    assert evaluate("v=spf1 redirect=a.example", a_example="v=spf1 mx ~all") == (2, "~", ())


def test_redirect_is_ignored_when_all_is_present() -> None:
    assert evaluate("v=spf1 -all redirect=a.example") == (0, "-", ())


def test_policy_of_an_included_record_is_not_the_policy_of_the_domain() -> None:
    _, qualifier, _ = evaluate("v=spf1 include:a.example", a_example="v=spf1 +all")
    assert qualifier is None


def test_reports_an_include_without_spf_record() -> None:
    _, _, problems = evaluate("v=spf1 include:gone.example -all")
    assert problems == ("gone.example",)


def test_reports_an_include_with_an_invalid_record() -> None:
    _, _, problems = evaluate("v=spf1 include:a.example -all", a_example="v=spf1 oops -all")
    assert problems == ("a.example",)


def test_does_not_follow_targets_that_contain_macros() -> None:
    assert evaluate("v=spf1 include:%{d}.example -all") == (1, "-", ())


def test_an_include_loop_terminates_and_exceeds_the_limit() -> None:
    lookups, _, _ = evaluate("v=spf1 include:a.example -all", a_example="v=spf1 include:a.example")
    assert lookups > 10
