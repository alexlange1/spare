"""Exact-arithmetic helpers shared by the scoring modules.

Configuration values (``Economics``) are floats such as ``0.95``. Scoring must not inherit binary rounding
from them, so every config number enters the maths through :func:`to_fraction`, which reads the float's
shortest decimal form (``0.95`` becomes ``19/20``, not ``4278419646001971/4503599627370496``). Every
validator therefore computes with the same exact rationals.
"""

from __future__ import annotations

import math
from fractions import Fraction

ZERO = Fraction(0)
ONE = Fraction(1)


def to_fraction(value: float | int | Fraction) -> Fraction:
    """Return ``value`` as an exact :class:`Fraction` using its shortest decimal representation.

    Raises:
        TypeError: for booleans or non-numeric values.
        ValueError: for NaN or infinite floats.
    """
    if isinstance(value, bool):
        raise TypeError("booleans are not numbers here")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"not a finite number: {value!r}")
        return Fraction(repr(value))
    raise TypeError(f"expected a number, got {type(value).__name__}")


def ratio(numerator: Fraction | int, denominator: Fraction | int) -> Fraction:
    """``numerator / denominator`` as a Fraction, or zero when the denominator is zero."""
    if denominator == 0:
        return ZERO
    return Fraction(numerator) / Fraction(denominator)
