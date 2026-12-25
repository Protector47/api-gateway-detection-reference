"""Command line interface: python -m api_gw_detect <command>."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .replay import load_events, load_rules, run_rules, triggered_rules
from .summary import build_summary
from .validate import validate_repo


def default_root() -> Path:
    return Path(__file__).resolve().parent.parent


def cmd_validate(args: argparse.Namespace) -> int:
    root = Path(args.root)
    errors, stats = validate_repo(root)
    if errors:
        print(f"Validation failed with {len(errors)} error(s):")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(
        "Validation passed: "
        f"{stats['catalog_files']} catalog files, {stats['detections']} detections, "
        f"{stats['sigma_rules']} Sigma rules, {stats['linked_rules']} linked rules, 0 errors"
    )
    return 0


def _print_alerts(label: str, alerts) -> None:
    print(f"{label}: {len(alerts)} alert(s), {len(triggered_rules(alerts))} rule(s) triggered")
    for alert in alerts:
        print(f"  {alert.describe()}")


def cmd_replay(args: argparse.Namespace) -> int:
    root = Path(args.root)
    rules_dir = Path(args.rules) if args.rules else root / "rules" / "sigma"
    rules = load_rules(rules_dir)
    if not rules:
        print(f"No rules found in {rules_dir}")
        return 1
    rule_names = {name for name, _ in rules}

    events = load_events(Path(args.fixtures))
    alerts = run_rules(rules, events)
    hit = triggered_rules(alerts)
    _print_alerts(f"{args.fixtures} ({len(events)} events)", alerts)

    if not args.benign:
        return 0

    benign_events = load_events(Path(args.benign))
    benign_alerts = run_rules(rules, benign_events)
    benign_hit = triggered_rules(benign_alerts)
    _print_alerts(f"{args.benign} ({len(benign_events)} events)", benign_alerts)

    failures = []
    missing = sorted(rule_names - hit)
    if missing:
        failures.append("rules not triggered by alert fixtures: " + ", ".join(missing))
    if benign_hit:
        failures.append("rules triggered by benign fixtures: " + ", ".join(sorted(benign_hit)))
    if failures:
        print("Replay verification failed:")
        for item in failures:
            print(f"  - {item}")
        return 1
    print(
        f"Replay verification passed: {len(hit)}/{len(rule_names)} rules triggered on alert fixtures, "
        f"{len(benign_hit)} rules triggered on benign fixtures"
    )
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    print(build_summary(Path(args.root)), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m api_gw_detect",
        description="Validate, replay, and summarize API gateway detection references.",
    )
    parser.add_argument("--root", default=str(default_root()), help="repository root (default: package parent)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate", help="validate catalog schema, IDs, and Sigma rules")
    p_validate.set_defaults(func=cmd_validate)

    p_replay = sub.add_parser("replay", help="replay JSONL fixtures against the Sigma rules")
    p_replay.add_argument("--fixtures", required=True, help="JSONL file to replay")
    p_replay.add_argument("--benign", help="benign JSONL file; enables pass/fail verification")
    p_replay.add_argument("--rules", help="rules directory (default: rules/sigma)")
    p_replay.set_defaults(func=cmd_replay)

    p_summary = sub.add_parser("summary", help="print a Markdown coverage summary")
    p_summary.set_defaults(func=cmd_summary)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
