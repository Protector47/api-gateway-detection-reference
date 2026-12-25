from pathlib import Path

from api_gw_detect.cli import main
from api_gw_detect.replay import load_events, load_rules, run_rules, triggered_rules
from api_gw_detect.sigma import evaluate_condition, rule_matches

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "sigma"
ALERTS = ROOT / "fixtures" / "alerts.jsonl"
BENIGN = ROOT / "fixtures" / "benign.jsonl"


def test_replay_triggers_all_15_rules_on_alerts():
    rules = load_rules(RULES)
    assert len(rules) == 15
    alerts = run_rules(rules, load_events(ALERTS))
    expected = {name for name, _ in rules}
    assert triggered_rules(alerts) == expected


def test_replay_triggers_no_rules_on_benign():
    rules = load_rules(RULES)
    alerts = run_rules(rules, load_events(BENIGN))
    assert alerts == []


def test_replay_cli_verification_passes(capsys):
    code = main(["replay", "--fixtures", str(ALERTS), "--benign", str(BENIGN)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Replay verification passed: 15/15" in out


def test_replay_cli_fails_when_benign_alerts(capsys):
    # Passing the alert file as the benign file must fail verification.
    code = main(["replay", "--fixtures", str(ALERTS), "--benign", str(ALERTS)])
    assert code == 1
    assert "Replay verification failed" in capsys.readouterr().out


def test_windowed_rules_use_aggregation():
    rules = dict(load_rules(RULES))
    windowed = {name for name, rule in rules.items() if isinstance(rule.get("replay"), dict)}
    assert len(windowed) >= 6
    alerts = run_rules(load_rules(RULES), load_events(ALERTS))
    kinds = {a.rule_file: a.kind for a in alerts}
    for name in windowed:
        assert kinds[name] == "aggregate"


def test_condition_logic():
    selections = {
        "selection_a": {"status": 401},
        "selection_b": {"auth_result": "failure"},
        "filter_health": {"route_class": "health"},
    }
    event = {"status": 200, "auth_result": "failure", "route_class": "auth"}
    assert evaluate_condition("1 of selection_* and not filter_health", selections, event)
    event_health = dict(event, route_class="health")
    assert not evaluate_condition("1 of selection_* and not filter_health", selections, event_health)
    assert evaluate_condition("selection_a or selection_b", selections, event)
    assert not evaluate_condition("selection_a and selection_b", selections, event)


def test_modifiers():
    rule = {"detection": {"selection": {"path|startswith": "/v1/", "status|gte": 400}, "condition": "selection"}}
    assert rule_matches(rule, {"path": "/v1/orders", "status": 404})
    assert not rule_matches(rule, {"path": "/v2/orders", "status": 404})
    assert not rule_matches(rule, {"path": "/v1/orders", "status": 200})
    rule_all = {"detection": {"selection": {"user_agent|contains|all": ["bot", "scan"]}, "condition": "selection"}}
    assert rule_all and rule_matches(rule_all, {"user_agent": "BotScan/1"})
    assert not rule_matches(rule_all, {"user_agent": "Bot/1"})
