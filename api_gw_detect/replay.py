"""Replay normalized JSONL gateway logs against the Sigma rules."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .sigma import SigmaError, get_field, rule_matches


@dataclass
class Alert:
    rule_file: str
    rule_id: str
    title: str
    level: str
    kind: str
    group: dict[str, Any] = field(default_factory=dict)
    count: int = 1
    first_seen: str | None = None
    last_seen: str | None = None
    request_ids: list[str] = field(default_factory=list)

    def describe(self) -> str:
        if self.kind == "aggregate":
            group = ", ".join(f"{k}={v}" for k, v in self.group.items())
            return (
                f"{self.rule_file} [{self.level}] {self.title} | {group} | "
                f"value={self.count} | {self.first_seen} to {self.last_seen}"
            )
        rid = self.request_ids[0] if self.request_ids else "-"
        return f"{self.rule_file} [{self.level}] {self.title} | request_id={rid} | {self.first_seen}"


def load_rules(rules_dir: Path) -> list[tuple[str, dict]]:
    rules = []
    for path in sorted(rules_dir.glob("*.yml")):
        with path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        if not isinstance(data, dict):
            raise SigmaError(f"{path.name}: rule is not a YAML mapping")
        rules.append((path.name, data))
    return rules


def load_events(path: Path) -> list[dict]:
    events = []
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{lineno}: record is not a JSON object")
            events.append(record)
    return events


def parse_ts(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"timestamp must be a string, got {value!r}")
    text = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _event_alert(rule_file: str, rule: dict, event: dict) -> Alert:
    rid = event.get("request_id")
    return Alert(
        rule_file=rule_file,
        rule_id=str(rule.get("id", "")),
        title=str(rule.get("title", "")),
        level=str(rule.get("level", "")),
        kind="event",
        first_seen=event.get("ts"),
        last_seen=event.get("ts"),
        request_ids=[str(rid)] if rid is not None else [],
    )


def _aggregate_alerts(rule_file: str, rule: dict, events: list[dict]) -> list[Alert]:
    spec = rule["replay"]
    window = int(spec["window_seconds"])
    group_by = list(spec.get("group_by") or [])
    metric = spec.get("metric", "count")
    distinct_field = spec.get("field")
    threshold = int(spec["threshold"])

    groups: dict[tuple, list[tuple[datetime, dict]]] = {}
    for event in events:
        key_parts = []
        skip = False
        for name in group_by:
            value = get_field(event, name)
            if value is None:
                skip = True
                break
            key_parts.append(value)
        if skip:
            continue
        groups.setdefault(tuple(key_parts), []).append((parse_ts(event.get("ts")), event))

    alerts: list[Alert] = []
    for key, items in groups.items():
        items.sort(key=lambda pair: pair[0])
        start = 0
        fired_until: datetime | None = None
        for end in range(len(items)):
            end_ts = items[end][0]
            while (end_ts - items[start][0]).total_seconds() > window:
                start += 1
            window_items = items[start : end + 1]
            if metric == "distinct":
                values = {
                    _hashable(get_field(ev, distinct_field))
                    for _, ev in window_items
                    if get_field(ev, distinct_field) is not None
                }
                value = len(values)
            else:
                value = len(window_items)
            if value < threshold:
                continue
            # Suppress repeat alerts for the same group while the previous
            # alerting window still covers the current event.
            if fired_until is not None and items[start][0] <= fired_until:
                continue
            fired_until = end_ts
            alerts.append(
                Alert(
                    rule_file=rule_file,
                    rule_id=str(rule.get("id", "")),
                    title=str(rule.get("title", "")),
                    level=str(rule.get("level", "")),
                    kind="aggregate",
                    group=dict(zip(group_by, key)),
                    count=value,
                    first_seen=window_items[0][1].get("ts"),
                    last_seen=window_items[-1][1].get("ts"),
                    request_ids=[str(ev.get("request_id")) for _, ev in window_items if ev.get("request_id")],
                )
            )
    return alerts


def _hashable(value: Any) -> Any:
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True)
    return value


def run_rules(rules: list[tuple[str, dict]], events: list[dict]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule_file, rule in rules:
        matched = [event for event in events if rule_matches(rule, event)]
        spec = rule.get("replay")
        if isinstance(spec, dict) and spec.get("mode", "aggregate") == "aggregate":
            alerts.extend(_aggregate_alerts(rule_file, rule, matched))
        else:
            alerts.extend(_event_alert(rule_file, rule, event) for event in matched)
    return alerts


def triggered_rules(alerts: list[Alert]) -> set[str]:
    return {alert.rule_file for alert in alerts}
