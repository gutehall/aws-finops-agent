import math

from aws_finops_agent.utils.js_number import (
    js_div,
    js_number,
    js_or_undefined,
    js_round,
    js_str,
    js_truthy,
    parse_float,
    to_fixed,
    to_locale_string,
)


def test_js_round_rounds_halves_up():
    assert [js_round(v) for v in (0.5, 1.5, 2.5, -0.5, -1.5, -2.6, 0.49999999999999994)] == [
        1, 2, 3, 0, -1, -3, 0
    ]
    assert math.isnan(js_round(math.nan))


def test_to_fixed_uses_the_exact_value_and_ties_away_from_zero():
    assert to_fixed(2.5, 0) == "3"
    assert to_fixed(0.125, 2) == "0.13"  # exact tie
    assert to_fixed(1.005, 2) == "1.00"  # 1.00499999... in binary
    assert to_fixed(-1.25, 1) == "-1.3"
    assert to_fixed(-0.0, 2) == "0.00"
    assert to_fixed(73.0, 2) == "73.00"
    assert to_fixed(math.nan, 1) == "NaN"


def test_parse_float_reads_the_numeric_prefix():
    assert parse_float("0.1") == 0.1
    assert parse_float(" 12abc") == 12
    assert parse_float(3) == 3.0
    assert math.isnan(parse_float("abc"))
    assert math.isnan(parse_float(None))


def test_js_str_formats_numbers_like_a_template_string():
    assert [js_str(v) for v in (2.0, 2, 0.5, 1e-7, 1e21, math.inf)] == [
        "2", "2", "0.5", "1e-7", "1e+21", "Infinity"
    ]


def test_js_truthy_and_js_div():
    assert not js_truthy(math.nan) and not js_truthy(0) and js_truthy(0.1)
    assert js_div(1, 0) == math.inf and js_div(-1, 0) == -math.inf
    assert math.isnan(js_div(0, 0))
    assert js_div(1, 4) == 0.25


def test_to_locale_string_groups_thousands_with_at_most_three_decimals():
    assert [to_locale_string(v) for v in (0, 15000, 5500, 2000000.0, 1234.5678, -1234.5, 0.0005)] == [
        "0", "15,000", "5,500", "2,000,000", "1,234.568", "-1,234.5", "0.001"
    ]
    assert to_locale_string(math.nan) == "NaN"


def test_js_number_matches_javascript_number_for_cli_and_llm_callers():
    assert js_number("") == 0.0
    assert math.isnan(js_number("", empty_as_zero=False))
    assert js_number("0x10") == 16
    assert js_number("0o10") == 8
    assert js_number("0b10") == 2
    assert js_number("Infinity") == math.inf
    assert math.isnan(js_number("abc"))
    assert js_or_undefined(None) == "undefined"
    assert js_or_undefined("idle") == "idle"
