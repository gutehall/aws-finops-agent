"""JavaScript number semantics the TypeScript CLI relied on.

Python's `round` rounds half to even and `str(2.0)` is "2.0"; the TypeScript code used
`Math.round`, `Number.prototype.toFixed`, `parseFloat` and template-string formatting.
These helpers reproduce those, so prices, savings and texts come out the same.
"""

from __future__ import annotations

import json
import math
import re
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

_FLOAT_PREFIX = re.compile(r"[+-]?(?:Infinity|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)")


def js_round(value: float) -> float:
    """`Math.round`: the nearest integer, halves toward +Infinity."""
    if math.isnan(value) or math.isinf(value):
        return value
    floor = math.floor(value)
    return float(floor + 1 if value - floor >= 0.5 else floor)


def to_fixed(value: float, digits: int = 0) -> str:
    """`Number.prototype.toFixed(digits)`: exact binary value, ties away from zero."""
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if abs(value) >= 1e21:
        return js_str(value)
    quantum = Decimal(1).scaleb(-digits)
    text = str(Decimal(value).quantize(quantum, rounding=ROUND_HALF_UP))
    # -0 prints without a sign; a negative that rounds to zero keeps it ("-0.00").
    if value == 0:
        text = text.lstrip("-")
    return text


def parse_float(value: Any) -> float:
    """`parseFloat(String(value))`: the longest numeric prefix, else NaN."""
    if isinstance(value, bool):
        return math.nan
    if isinstance(value, (int, float)):
        return float(value)
    if value is None:
        return math.nan
    match = _FLOAT_PREFIX.match(str(value).lstrip())
    if not match:
        return math.nan
    text = match.group(0)
    if text.endswith("Infinity"):
        return -math.inf if text.startswith("-") else math.inf
    return float(text)


def js_truthy(value: Any) -> bool:
    """JavaScript truthiness for numbers, strings and None (NaN and 0 are falsy)."""
    if isinstance(value, float) and math.isnan(value):
        return False
    return bool(value)


def js_str(value: Any) -> str:
    """`String(value)` for numbers, as a template string interpolates them."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    text = repr(value)
    if "e" in text:
        mantissa, exponent = text.split("e")
        sign = "-" if exponent.startswith("-") else "+"
        text = f"{mantissa}e{sign}{int(exponent.lstrip('+-'))}"
    return text


def js_div(numerator: float, denominator: float) -> float:
    """`a / b` with JavaScript's results for a zero divisor (Infinity, -Infinity, NaN)."""
    if denominator == 0:
        if numerator == 0 or math.isnan(numerator):
            return math.nan
        return math.copysign(math.inf, numerator) * math.copysign(1.0, denominator)
    return numerator / denominator


def _json_value(value: Any, omit_none: bool = True) -> Any:
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value.is_integer() and abs(value) < 1e21:
            return int(value)
        return value
    if isinstance(value, dict):
        # None stands for `undefined` here: JSON.stringify leaves such keys out.
        return {
            k: _json_value(v, omit_none)
            for k, v in value.items()
            if v is not None or not omit_none
        }
    if isinstance(value, (list, tuple)):
        return [_json_value(v, omit_none) for v in value]
    return value


def json_stringify(value: Any, omit_none: bool = True, default: Any = None) -> str:
    """`JSON.stringify(value)` without indent. Whole floats print as integers. With `omit_none`,
    dict entries whose value is None are left out, as JSON.stringify leaves out `undefined`;
    otherwise they print as `null`.
    """
    return json.dumps(
        _json_value(value, omit_none), separators=(",", ":"), ensure_ascii=False, default=default
    )


def to_locale_string(value: float) -> str:
    """`Number.prototype.toLocaleString()` in the en-US locale: thousands separators and at
    most three fraction digits, halves rounded away from zero.
    """
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "∞" if value > 0 else "-∞"
    rounded = Decimal(repr(float(value))).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)
    if rounded == 0:
        return "-0" if math.copysign(1.0, value) < 0 else "0"
    sign = "-" if rounded < 0 else ""
    whole, _, fraction = f"{abs(rounded):f}".partition(".")
    fraction = fraction.rstrip("0")
    text = f"{int(whole):,}"
    return f"{sign}{text}.{fraction}" if fraction else f"{sign}{text}"


_JS_DECIMAL = re.compile(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
_JS_RADIX = {"x": (16, "0-9a-fA-F"), "o": (8, "0-7"), "b": (2, "01")}


def js_number(text: str, *, empty_as_zero: bool = True) -> float:
    """`Number(text)` for a string already trimmed of whitespace.

    Decimal, Infinity, and 0x/0o/0b literals parse; anything else is NaN.
    With `empty_as_zero`, an empty string is 0, as in JavaScript. Without it, empty is NaN.
    """
    if text == "":
        return 0.0 if empty_as_zero else math.nan
    if _JS_DECIMAL.fullmatch(text):
        return float(text.replace("Infinity", "inf"))
    if len(text) > 2 and text[0] == "0" and text[1].lower() in _JS_RADIX:
        base, digits = _JS_RADIX[text[1].lower()]
        if re.fullmatch(f"[{digits}]+", text[2:]):
            return float(int(text[2:], base))
    return math.nan


def js_or_undefined(value: str | None) -> str:
    """A possibly missing string as a JavaScript template literal prints it."""
    return "undefined" if value is None else value
