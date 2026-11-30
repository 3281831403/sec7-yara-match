"""Public contract tests for rule compilation and byte scanning."""

from __future__ import annotations

from yaramatch import (
    evaluate,
    find_matches,
    parse_rule,
    parse_string_def,
    scan,
)


def test_hex_nibble_wildcards_bind_the_expected_nibble() -> None:
    sdef = parse_string_def("$h = { 4D 5? 00 }")
    assert find_matches(sdef, b"\x4d\x5a\x00\x4d\x59\x00") == [(0, 3, None), (3, 3, None)]


def test_nocase_folds_both_pattern_and_data() -> None:
    sdef = parse_string_def('$a = "Malware" nocase')
    assert find_matches(sdef, b"xMALWAREy") == [(1, 7, None)]


def test_wide_strings_use_two_bytes_per_character() -> None:
    sdef = parse_string_def('$w = "cmd" wide')
    assert find_matches(sdef, b"\x00c\x00m\x00d\x00") == [(1, 6, None)]


def test_and_binds_tighter_than_or() -> None:
    rule = parse_rule(
        """
rule precedence {
  strings:
    $a = "alpha"
    $b = "beta"
    $c = "gamma"
  condition:
    $a or $b and $c
}
"""
    )
    assert evaluate(rule, b"alpha beta") is True


def test_identifier_matches_advance_past_each_hit() -> None:
    rule = parse_rule(
        """
rule overlap {
  strings:
    $a = "aa"
  condition:
    #a == 2
}
"""
    )
    matches = scan(rule, b"aaaa")
    assert [(match.offset, match.length) for match in matches] == [(0, 2), (2, 2)]
    assert evaluate(rule, b"aaaa") is True