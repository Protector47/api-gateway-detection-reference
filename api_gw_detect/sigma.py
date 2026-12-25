"""Minimal Sigma subset evaluator for normalized gateway log records.

Supported per-field matching:
  equality, lists (OR), null checks, and the modifiers
  contains, startswith, endswith, re, gt, gte, lt, lte, and all.

Supported conditions:
  selection names combined with and, or, not, and parentheses,
  plus "1 of x*", "all of x*", "1 of them", and "all of them".

Windowed rules carry a "replay" block that the replay command uses to
aggregate matching events over a time window.
"""

from __future__ import annotations

import re
from typing import Any

LIST_MODIFIERS = {"contains", "startswith", "endswith", "re"}
NUMERIC_MODIFIERS = {"gt", "gte", "lt", "lte"}
KNOWN_MODIFIERS = LIST_MODIFIERS | NUMERIC_MODIFIERS | {"all"}


class SigmaError(ValueError):
    """Raised when a rule uses syntax this evaluator does not support."""


def get_field(event: dict, name: str) -> Any:
    """Resolve a field, supporting dotted paths for nested records."""
    if name in event:
        return event[name]
    current: Any = event
    for part in name.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _equal(actual: Any, expected: Any) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    if isinstance(expected, bool) or isinstance(actual, bool):
        return actual is expected
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return actual == expected
    return _as_text(actual).lower() == _as_text(expected).lower()


def _compare(actual: Any, expected: Any, modifier: str) -> bool:
    try:
        left = float(actual)
        right = float(expected)
    except (TypeError, ValueError):
        return False
    if modifier == "gt":
        return left > right
    if modifier == "gte":
        return left >= right
    if modifier == "lt":
        return left < right
    return left <= right


def _match_one(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    string_mods = [m for m in modifiers if m in LIST_MODIFIERS]
    numeric_mods = [m for m in modifiers if m in NUMERIC_MODIFIERS]
    if numeric_mods:
        return _compare(actual, expected, numeric_mods[0])
    if not string_mods:
        return _equal(actual, expected)
    if actual is None:
        return False
    text = _as_text(actual)
    needle = _as_text(expected)
    mod = string_mods[0]
    if mod == "re":
        return re.search(needle, text) is not None
    text = text.lower()
    needle = needle.lower()
    if mod == "contains":
        return needle in text
    if mod == "startswith":
        return text.startswith(needle)
    return text.endswith(needle)


def match_field(event: dict, key: str, expected: Any) -> bool:
    parts = key.split("|")
    name = parts[0]
    modifiers = parts[1:]
    unknown = [m for m in modifiers if m not in KNOWN_MODIFIERS]
    if unknown:
        raise SigmaError(f"unsupported modifier(s) on field '{key}': {', '.join(unknown)}")
    actual = get_field(event, name)
    if isinstance(expected, list):
        results = [_match_one(actual, item, modifiers) for item in expected]
        if "all" in modifiers:
            return bool(results) and all(results)
        return any(results)
    return _match_one(actual, expected, modifiers)


def match_selection(event: dict, selection: Any) -> bool:
    """A selection is a mapping (AND of fields) or a list of mappings (OR)."""
    if isinstance(selection, list):
        return any(match_selection(event, item) for item in selection)
    if not isinstance(selection, dict):
        raise SigmaError("selection must be a mapping or a list of mappings")
    return all(match_field(event, key, value) for key, value in selection.items())


_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


def _tokenize(condition: str) -> list[str]:
    return _TOKEN_RE.findall(condition)


class _ConditionParser:
    def __init__(self, tokens: list[str], names: list[str], results: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.names = names
        self.results = results

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise SigmaError("unexpected end of condition")
        self.pos += 1
        return token

    def parse(self) -> bool:
        value = self.parse_or()
        if self.peek() is not None:
            raise SigmaError(f"unexpected token '{self.peek()}' in condition")
        return value

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            right = self.parse_and()
            value = value or right
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            right = self.parse_not()
            value = value and right
        return value

    def parse_not(self) -> bool:
        token = self.peek()
        if token is not None and token.lower() == "not":
            self.take()
            return not self.parse_not()
        return self.parse_atom()

    def _expand(self, pattern: str) -> list[str]:
        if pattern == "them":
            return list(self.names)
        if pattern.endswith("*"):
            prefix = pattern[:-1]
            matched = [n for n in self.names if n.startswith(prefix)]
        else:
            matched = [n for n in self.names if n == pattern]
        if not matched:
            raise SigmaError(f"condition pattern '{pattern}' matches no selection")
        return matched

    def parse_atom(self) -> bool:
        token = self.take()
        if token == "(":
            value = self.parse_or()
            if self.take() != ")":
                raise SigmaError("missing closing parenthesis in condition")
            return value
        lowered = token.lower()
        if lowered in {"1", "all"}:
            of_token = self.take()
            if of_token.lower() != "of":
                raise SigmaError(f"expected 'of' after '{token}' in condition")
            pattern = self.take()
            values = [self.results[n] for n in self._expand(pattern)]
            return any(values) if lowered == "1" else all(values)
        if token not in self.results:
            raise SigmaError(f"condition references unknown selection '{token}'")
        return self.results[token]


def evaluate_condition(condition: Any, selections: dict[str, Any], event: dict) -> bool:
    if isinstance(condition, list):
        return any(evaluate_condition(c, selections, event) for c in condition)
    if not isinstance(condition, str):
        raise SigmaError("condition must be a string or a list of strings")
    names = list(selections.keys())
    results = {name: match_selection(event, selections[name]) for name in names}
    parser = _ConditionParser(_tokenize(condition), names, results)
    return parser.parse()


def rule_matches(rule: dict, event: dict) -> bool:
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise SigmaError("rule has no detection block")
    condition = detection.get("condition")
    selections = {k: v for k, v in detection.items() if k not in {"condition", "timeframe"}}
    return evaluate_condition(condition, selections, event)
