![API Gateway Detection Reference | Protector47](assets/banner.svg)

# API Gateway Detection Reference

[![CI](https://github.com/Protector47/api-gateway-detection-reference/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/api-gateway-detection-reference/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Detection and verification notes for abuse that shows up in API gateway, edge, and service mesh telemetry. The catalog covers NGINX, Envoy, AWS API Gateway, Kong, and Cloudflare HTTP and GraphQL logs.

Each catalog entry describes the signal, the telemetry it needs, common false positives, tuning notes, and triage steps. Fifteen entries link to Sigma rules. An offline Python tool validates the catalog and replays synthetic gateway logs against those rules.

This repository covers the gateway layer. Application logging is covered in [appsec-detection-reference](https://github.com/Protector47/appsec-detection-reference), and cloud control plane audit logs are covered in [cloud-detection-engineering-reference](https://github.com/Protector47/cloud-detection-engineering-reference).

## Quickstart

```bash
git clone https://github.com/Protector47/api-gateway-detection-reference.git
cd api-gateway-detection-reference
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Validate catalog schema, IDs, and Sigma rules
python -m api_gw_detect validate

# Replay synthetic logs and verify expected results
python -m api_gw_detect replay --fixtures fixtures/alerts.jsonl --benign fixtures/benign.jsonl

# Print coverage by domain and severity
python -m api_gw_detect summary

# Run the test suite
pytest -v
```

To replay a single JSONL file of normalized gateway records and list the alerts:

```bash
python -m api_gw_detect replay --fixtures fixtures/alerts.jsonl
```

## Repository layout

```
.
├── api_gw_detect/          Offline CLI: validate, replay, summary
├── assets/                 Banner and logo
├── catalog/detections/     30 detections in 6 domain files
├── fixtures/               Synthetic JSONL gateway logs (benign and alerts)
├── guides/                 Logging schema, signal notes, triage runbook
├── rules/sigma/            15 Sigma rules
├── tests/                  pytest suite
└── .github/workflows/      CI
```

## Coverage

| Domain | Catalog file | Detections | Sigma rules |
| --- | --- | ---: | ---: |
| Enumeration and BOLA | [`catalog/detections/01_enumeration_bola.yaml`](catalog/detections/01_enumeration_bola.yaml) | 5 | 2 |
| Auth and token abuse | [`catalog/detections/02_auth_token_abuse.yaml`](catalog/detections/02_auth_token_abuse.yaml) | 5 | 4 |
| Rate limit evasion | [`catalog/detections/03_rate_limit_evasion.yaml`](catalog/detections/03_rate_limit_evasion.yaml) | 5 | 2 |
| GraphQL abuse | [`catalog/detections/04_graphql_abuse.yaml`](catalog/detections/04_graphql_abuse.yaml) | 5 | 3 |
| Webhook abuse | [`catalog/detections/05_webhook_abuse.yaml`](catalog/detections/05_webhook_abuse.yaml) | 5 | 2 |
| Egress and routing | [`catalog/detections/06_egress_and_routing.yaml`](catalog/detections/06_egress_and_routing.yaml) | 5 | 2 |
| **Total** | | **30** | **15** |

Detection IDs run from `APIGW-001` to `APIGW-030`. Each entry maps to an OWASP API Security Top 10 (2023) category and a high-level tactic.

## Sigma rules and replay

The Sigma rules use standard fields (`title`, `id`, `logsource`, `detection`, `level`) and match normalized records described in [guides/01-gateway-logging-schema.md](guides/01-gateway-logging-schema.md).

Windowed rules add a `replay` block used by the offline replay tool:

```yaml
replay:
  mode: aggregate
  window_seconds: 300
  group_by:
    - actor_id
  metric: distinct
  field: resource_id
  threshold: 12
```

Rules without a `replay` block alert on each matching event. The replay evaluator supports equality, lists, and the `contains`, `startswith`, `endswith`, `re`, `gt`, `gte`, `lt`, `lte`, and `all` modifiers, plus `and`, `or`, `not`, parentheses, and `1 of` / `all of` conditions.

## Guides

1. [Gateway Logging Schema](guides/01-gateway-logging-schema.md)
2. [BOLA and Enumeration Signals](guides/02-bola-and-enumeration-signals.md)
3. [Token and API Key Anomalies](guides/03-token-and-api-key-anomalies.md)
4. [GraphQL Telemetry and Abuse](guides/04-graphql-telemetry-and-abuse.md)
5. [Rate Limit and Quota Evasion](guides/05-rate-limit-and-quota-evasion.md)
6. [Webhook and Callback Verification](guides/06-webhook-and-callback-verification.md)
7. [Triage and Tuning Runbook](guides/07-triage-and-tuning-runbook.md)

## Scope

This repository is defensive. Fixtures are synthetic gateway log records with documentation IP ranges and placeholder identifiers. It contains no attack tooling. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47) | https://www.protector47.com/
