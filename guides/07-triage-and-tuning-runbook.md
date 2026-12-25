# Triage and Tuning Runbook

## 1. Confirm the alert

- Identify the rule, the catalog ID, and the grouping key (actor, token, IP, upstream).
- Pull the gateway records for the window using request IDs from the alert.
- Check that the fields the rule depends on were populated correctly. Missing normalization often causes false alerts.

## 2. Scope

- List actors, tokens, API keys, source IPs, and ASNs involved.
- List routes, object IDs, and tenants touched.
- Check response codes. Successful responses to suspicious requests raise priority.

## 3. Correlate

| Alert area | Check also |
| --- | --- |
| Enumeration and BOLA | Token ASN jumps, revoked token reuse |
| Authentication failures | Success after failures, new ASN or user agent |
| Rate limit evasion | Path normalization differences, GraphQL batching |
| GraphQL | Upstream timeout bursts on the GraphQL service |
| Webhooks | Source allowlist misses, duplicate event IDs |
| Routing | Recent gateway or mesh configuration changes |

## 4. Decide

- **Benign:** known job, integration, scanner, or client bug. Record the reason and tune.
- **Suspicious:** pattern matches abuse but no impact confirmed. Increase monitoring, contact the credential owner if appropriate.
- **Confirmed:** unauthorized access or successful abuse. Revoke credentials, preserve logs, and involve the API owner.

## 5. Tune

- Change thresholds based on baselines, not single incidents.
- Prefer exclusions by stable attributes (service account, key type, source class) over exclusions by IP alone.
- Add a fixture for every tuning change: a benign record that must not alert, or an alert record that must still alert.
- Run the checks:

```bash
python -m api_gw_detect validate
python -m api_gw_detect replay --fixtures fixtures/alerts.jsonl --benign fixtures/benign.jsonl
pytest -v
```

## 6. Record

For each closed alert, record the rule, decision, reason, and any tuning change. Review repeated benign alerts monthly and adjust the catalog entry's `false_positives` and `tuning` notes.
