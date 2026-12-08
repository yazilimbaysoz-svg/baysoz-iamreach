"""Wildcard, ARN and condition matching for baysoz-iamreach.

Baysöz Labs <baysozlabs@proton.me>

Implements the subset of IAM matching semantics that the oracle relies on:
case-insensitive action globs, case-sensitive ARN globs, and the condition
operators most frequently used in trust and resource policies, including
``ForAllValues``/``ForAnyValue`` set qualifiers and ``IfExists`` suffixes.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from typing import Any

_NEGATED_OPERATORS = {
    "StringNotEquals": "StringEquals",
    "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
    "StringNotLike": "StringLike",
    "ArnNotEquals": "ArnEquals",
    "ArnNotLike": "ArnLike",
    "NumericNotEquals": "NumericEquals",
    "DateNotEquals": "DateEquals",
    "NotIpAddress": "IpAddress",
}

_KNOWN_OPERATORS = {
    "StringEquals",
    "StringEqualsIgnoreCase",
    "StringLike",
    "ArnEquals",
    "ArnLike",
    "Bool",
    "NumericEquals",
    "NumericLessThan",
    "NumericLessThanEquals",
    "NumericGreaterThan",
    "NumericGreaterThanEquals",
    "DateEquals",
    "DateLessThan",
    "DateLessThanEquals",
    "DateGreaterThan",
    "DateGreaterThanEquals",
    "IpAddress",
    "Null",
}


@lru_cache(maxsize=4096)
def _compiled(pattern: str, ignore_case: bool) -> re.Pattern[str]:
    pieces: list[str] = ["^"]
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        elif char == "?":
            pieces.append(".")
        else:
            pieces.append(re.escape(char))
    pieces.append("$")
    flags = re.IGNORECASE if ignore_case else 0
    return re.compile("".join(pieces), flags)


def glob_match(pattern: str, value: str, *, ignore_case: bool = False) -> bool:
    """Match an IAM wildcard pattern (``*`` and ``?``) against a value."""
    return _compiled(pattern, ignore_case).match(value) is not None


def action_matches(pattern: str, action: str) -> bool:
    """IAM action names are compared case-insensitively."""
    return glob_match(pattern, action, ignore_case=True)


def arn_matches(pattern: str, resource: str) -> bool:
    """ARN globs are compared case-sensitively."""
    return glob_match(pattern, resource, ignore_case=False)


@dataclass(frozen=True, slots=True)
class ConditionResult:
    """Outcome of evaluating a condition block."""

    satisfied: bool
    decidable: bool


def _as_strings(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    return (str(value),)


def _parse_operator(operator: str) -> tuple[str, str | None, bool]:
    parts = operator.split(":")
    qualifier: str | None = None
    if parts and parts[0] in ("ForAllValues", "ForAnyValue"):
        qualifier = parts.pop(0)
    base = parts[0] if parts else ""
    if_exists = False
    if base.endswith("IfExists"):
        if_exists = True
        base = base[: -len("IfExists")]
    return base, qualifier, if_exists


def _to_number(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _to_epoch(value: str) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        pass
    try:
        normalised = value.replace("Z", "+00:00")
        return datetime.fromisoformat(normalised).timestamp()
    except ValueError:
        return None


def _ip_in_range(value: str, ranges: tuple[str, ...]) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    for candidate in ranges:
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


def _positive_holds(base: str, value: str, expected: tuple[str, ...]) -> bool:
    if base == "StringEquals":
        return value in expected
    if base == "StringEqualsIgnoreCase":
        folded = value.casefold()
        return any(folded == candidate.casefold() for candidate in expected)
    if base == "StringLike":
        return any(glob_match(pattern, value) for pattern in expected)
    if base == "ArnEquals":
        return value in expected
    if base == "ArnLike":
        return any(arn_matches(pattern, value) for pattern in expected)
    if base == "Bool":
        lowered = value.lower()
        return any(lowered == candidate.lower() for candidate in expected)
    if base == "IpAddress":
        return _ip_in_range(value, expected)
    if base.startswith("Numeric"):
        number = _to_number(value)
        if number is None:
            return False
        for candidate in expected:
            other = _to_number(candidate)
            if other is None:
                continue
            if _numeric_compare(base, number, other):
                return True
        return False
    if base.startswith("Date"):
        stamp = _to_epoch(value)
        if stamp is None:
            return False
        for candidate in expected:
            other = _to_epoch(candidate)
            if other is None:
                continue
            if _date_compare(base, stamp, other):
                return True
        return False
    return False


def _numeric_compare(base: str, left: float, right: float) -> bool:
    if base == "NumericEquals":
        return left == right
    if base == "NumericLessThan":
        return left < right
    if base == "NumericLessThanEquals":
        return left <= right
    if base == "NumericGreaterThan":
        return left > right
    if base == "NumericGreaterThanEquals":
        return left >= right
    return False


def _date_compare(base: str, left: float, right: float) -> bool:
    if base == "DateEquals":
        return left == right
    if base == "DateLessThan":
        return left < right
    if base == "DateLessThanEquals":
        return left <= right
    if base == "DateGreaterThan":
        return left > right
    if base == "DateGreaterThanEquals":
        return left >= right
    return False


def _evaluate_key(
    base: str,
    qualifier: str | None,
    if_exists: bool,
    present: bool,
    value: Any,
    expected: tuple[str, ...],
) -> ConditionResult:
    if base == "Null":
        wants_absent = any(candidate.lower() == "true" for candidate in expected)
        return ConditionResult((not present) == wants_absent, True)

    if not present:
        if if_exists:
            return ConditionResult(True, True)
        if base in _NEGATED_OPERATORS:
            return ConditionResult(True, True)
        return ConditionResult(True, False)

    if base not in _KNOWN_OPERATORS:
        return ConditionResult(True, False)

    values = _as_strings(value)
    negated = base in _NEGATED_OPERATORS
    positive_base = _NEGATED_OPERATORS.get(base, base)

    def predicate(item: str) -> bool:
        return _positive_holds(positive_base, item, expected)

    if qualifier == "ForAllValues":
        if not values:
            return ConditionResult(True, True)
        if negated:
            return ConditionResult(all(not predicate(item) for item in values), True)
        return ConditionResult(all(predicate(item) for item in values), True)

    if qualifier == "ForAnyValue":
        if negated:
            return ConditionResult(any(not predicate(item) for item in values), True)
        return ConditionResult(any(predicate(item) for item in values), True)

    if negated:
        return ConditionResult(all(not predicate(item) for item in values), True)
    return ConditionResult(any(predicate(item) for item in values), True)


def check_conditions(conditions: Mapping[str, Mapping[str, Any]] | None,
                     context: Mapping[str, Any] | None) -> ConditionResult:
    """Evaluate a condition block against a request context.

    When ``context`` is ``None`` every condition is treated as *possibly*
    satisfied but undecidable, which lets the escalation engine report a
    conditional grant rather than silently dropping it.
    """
    if not conditions:
        return ConditionResult(True, True)
    if context is None:
        return ConditionResult(True, False)

    normalised = {key.lower(): val for key, val in context.items()}
    decidable = True
    for operator, pairs in conditions.items():
        base, qualifier, if_exists = _parse_operator(operator)
        for key, raw_expected in pairs.items():
            expected = _as_strings(raw_expected)
            present = key.lower() in normalised
            value = normalised.get(key.lower())
            result = _evaluate_key(base, qualifier, if_exists, present, value, expected)
            if not result.satisfied:
                return ConditionResult(False, result.decidable)
            if not result.decidable:
                decidable = False
    return ConditionResult(True, decidable)
