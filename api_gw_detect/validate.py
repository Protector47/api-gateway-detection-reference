"""Validate the detection catalog and Sigma rule files."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import yaml

from .sigma import KNOWN_MODIFIERS, SigmaError, match_selection

CATALOG_FIELDS = [
    "id",
    "title",
    "domain",
    "severity",
    "owasp_api",
    "tactic",
    "telemetry_sources",
    "signal",
    "false_positives",
    "tuning",
    "verification",
    "triage_steps",
]
LIST_FIELDS = {"telemetry_sources", "false_positives", "triage_steps"}
SEVERITIES = {"low", "medium", "high", "critical"}
DOMAINS = {
    "enumeration_bola",
    "auth_token_abuse",
    "rate_limit_evasion",
    "graphql_abuse",
    "webhook_abuse",
    "egress_and_routing",
}
EXPECTED_IDS = [f"APIGW-{n:03d}" for n in range(1, 31)]
SIGMA_REQUIRED = ["title", "id", "status", "description", "logsource", "detection", "level"]
SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
SIGMA_STATUS = {"experimental", "test", "stable", "deprecated", "unsupported"}
TELEMETRY_SOURCES = {
    "nginx_access",
    "envoy_access",
    "aws_apigw_access",
    "kong_http_log",
    "cloudflare_http",
    "cloudflare_graphql",
    "mesh_access",
    "webhook_receiver",
    "idp_audit",
}
REPLAY_METRICS = {"count", "distinct"}


def _load_yaml(path: Path, errors: list[str]):
    try:
        with path.open("r", encoding="utf-8") as handle:
            return yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        errors.append(f"{path.name}: invalid YAML: {exc}")
        return None


def _check_selection_fields(rule_name: str, selection, errors: list[str]) -> None:
    if isinstance(selection, list):
        for item in selection:
            _check_selection_fields(rule_name, item, errors)
        return
    if not isinstance(selection, dict):
        errors.append(f"{rule_name}: selection must be a mapping or list of mappings")
        return
    for key in selection:
        parts = str(key).split("|")
        for mod in parts[1:]:
            if mod not in KNOWN_MODIFIERS:
                errors.append(f"{rule_name}: unsupported modifier '{mod}' on '{key}'")


def validate_sigma_rule(path: Path, errors: list[str]) -> dict | None:
    rule = _load_yaml(path, errors)
    name = path.name
    if rule is None:
        return None
    if not isinstance(rule, dict):
        errors.append(f"{name}: rule must be a YAML mapping")
        return None
    for key in SIGMA_REQUIRED:
        if key not in rule or rule[key] in (None, "", [], {}):
            errors.append(f"{name}: missing required Sigma field '{key}'")
    try:
        uuid.UUID(str(rule.get("id", "")))
    except ValueError:
        errors.append(f"{name}: id is not a valid UUID")
    if rule.get("level") not in SIGMA_LEVELS:
        errors.append(f"{name}: level '{rule.get('level')}' is not a Sigma level")
    if rule.get("status") not in SIGMA_STATUS:
        errors.append(f"{name}: status '{rule.get('status')}' is not a Sigma status")
    if "logsource" in rule and not isinstance(rule["logsource"], dict):
        errors.append(f"{name}: logsource must be a mapping")
    detection = rule.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append(f"{name}: detection block has no condition")
        selections = {k: v for k, v in detection.items() if k not in {"condition", "timeframe"}}
        if not selections:
            errors.append(f"{name}: detection block has no selections")
        for sel in selections.values():
            _check_selection_fields(name, sel, errors)
        condition = detection.get("condition")
        if condition is not None and selections:
            try:
                match_selection  # keep import used for clarity
                from .sigma import evaluate_condition

                evaluate_condition(condition, selections, {})
            except SigmaError as exc:
                errors.append(f"{name}: condition error: {exc}")
            except re.error as exc:
                errors.append(f"{name}: invalid regex in selection: {exc}")
    elif "detection" in rule:
        errors.append(f"{name}: detection must be a mapping")

    replay = rule.get("replay")
    if replay is not None:
        if not isinstance(replay, dict):
            errors.append(f"{name}: replay block must be a mapping")
        else:
            mode = replay.get("mode", "aggregate")
            if mode not in {"aggregate", "event"}:
                errors.append(f"{name}: replay.mode must be aggregate or event")
            if mode == "aggregate":
                window = replay.get("window_seconds")
                if not isinstance(window, int) or window <= 0:
                    errors.append(f"{name}: replay.window_seconds must be a positive integer")
                threshold = replay.get("threshold")
                if not isinstance(threshold, int) or threshold <= 0:
                    errors.append(f"{name}: replay.threshold must be a positive integer")
                metric = replay.get("metric", "count")
                if metric not in REPLAY_METRICS:
                    errors.append(f"{name}: replay.metric must be count or distinct")
                if metric == "distinct" and not replay.get("field"):
                    errors.append(f"{name}: replay.field is required for distinct metric")
                group_by = replay.get("group_by")
                if not isinstance(group_by, list) or not group_by:
                    errors.append(f"{name}: replay.group_by must be a non-empty list")
    return rule


def validate_catalog_file(path: Path, errors: list[str]) -> list[dict]:
    data = _load_yaml(path, errors)
    name = path.name
    if data is None:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("detections"), list):
        errors.append(f"{name}: expected a mapping with a 'detections' list")
        return []
    entries = []
    for index, entry in enumerate(data["detections"], start=1):
        if not isinstance(entry, dict):
            errors.append(f"{name}: detection #{index} is not a mapping")
            continue
        label = f"{name}: {entry.get('id', f'detection #{index}')}"
        for key in CATALOG_FIELDS:
            if key not in entry or entry[key] in (None, "", [], {}):
                errors.append(f"{label}: missing required field '{key}'")
        for key in LIST_FIELDS:
            if key in entry and not isinstance(entry[key], list):
                errors.append(f"{label}: '{key}' must be a list")
        if entry.get("severity") not in SEVERITIES:
            errors.append(f"{label}: severity '{entry.get('severity')}' is not valid")
        if entry.get("domain") not in DOMAINS:
            errors.append(f"{label}: domain '{entry.get('domain')}' is not valid")
        if "domain" in data and data["domain"] != entry.get("domain"):
            errors.append(f"{label}: domain does not match file domain '{data['domain']}'")
        for source in entry.get("telemetry_sources") or []:
            if source not in TELEMETRY_SOURCES:
                errors.append(f"{label}: unknown telemetry source '{source}'")
        entries.append(entry)
    return entries


def validate_repo(root: Path) -> tuple[list[str], dict]:
    errors: list[str] = []
    catalog_dir = root / "catalog" / "detections"
    rules_dir = root / "rules" / "sigma"
    catalog_files = sorted(catalog_dir.glob("*.yaml"))
    rule_files = sorted(rules_dir.glob("*.yml"))
    if len(catalog_files) != 6:
        errors.append(f"expected 6 catalog files, found {len(catalog_files)}")
    if len(rule_files) != 15:
        errors.append(f"expected 15 Sigma rules, found {len(rule_files)}")

    entries: list[dict] = []
    for path in catalog_files:
        entries.extend(validate_catalog_file(path, errors))

    ids = [str(e.get("id")) for e in entries]
    duplicates = sorted({i for i in ids if ids.count(i) > 1})
    for dup in duplicates:
        errors.append(f"duplicate detection id {dup}")
    missing = [i for i in EXPECTED_IDS if i not in ids]
    extra = [i for i in ids if i not in EXPECTED_IDS]
    if missing:
        errors.append(f"missing detection ids: {', '.join(missing)}")
    if extra:
        errors.append(f"unexpected detection ids: {', '.join(extra)}")

    rules: dict[str, dict] = {}
    sigma_ids: dict[str, str] = {}
    for path in rule_files:
        rule = validate_sigma_rule(path, errors)
        if rule is None:
            continue
        rules[path.name] = rule
        rid = str(rule.get("id"))
        if rid in sigma_ids:
            errors.append(f"{path.name}: Sigma id duplicates {sigma_ids[rid]}")
        sigma_ids[rid] = path.name

    referenced: set[str] = set()
    for entry in entries:
        link = entry.get("sigma_rule")
        if link in (None, ""):
            continue
        link = str(link)
        if "/" in link or "\\" in link:
            errors.append(f"{entry.get('id')}: sigma_rule must be a file name, got '{link}'")
            continue
        if not (rules_dir / link).is_file():
            errors.append(f"{entry.get('id')}: linked Sigma rule '{link}' not found")
        referenced.add(link)
    for path in rule_files:
        if path.name not in referenced:
            errors.append(f"{path.name}: Sigma rule is not linked from any catalog entry")

    stats = {
        "catalog_files": len(catalog_files),
        "detections": len(entries),
        "sigma_rules": len(rule_files),
        "linked_rules": len(referenced & {p.name for p in rule_files}),
    }
    return errors, stats
