# Contributing

Contributions that improve detection accuracy, reduce false positives, or add fixture coverage are welcome. Keep all content defensive.

## Adding or changing a detection

1. Edit the matching file under `catalog/detections/`.
2. Use the next free ID in the `APIGW-xxx` series. IDs must be unique.
3. Fill every required field: `id`, `title`, `domain`, `severity`, `owasp_api`, `tactic`, `telemetry_sources`, `signal`, `false_positives`, `tuning`, `verification`, `triage_steps`.
4. Keep `owasp_api` at the OWASP API Security Top 10 parent category and `tactic` at a high-level tactic.
5. If the detection has a Sigma rule, set `sigma_rule` to the file name under `rules/sigma/`.

## Adding or changing a Sigma rule

1. Add the rule under `rules/sigma/` with a unique UUID.
2. Link it from a catalog entry.
3. Add synthetic records to `fixtures/alerts.jsonl` that trigger it, and near-miss records to `fixtures/benign.jsonl` that must not.
4. Use normalized field names from `guides/01-gateway-logging-schema.md`.

## Content rules

- No attack scripts, exploit code, payload collections, or scanning tools.
- Fixtures contain simulated gateway log records only. Use documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and placeholder identifiers.
- Never commit real tokens, API keys, customer logs, or internal hostnames.
- Write short, direct notes.
- Do not use em dashes (U+2014) or en dashes (U+2013). Use commas, periods, colons, or parentheses.

## Checks

```bash
pip install -r requirements.txt
python -m api_gw_detect validate
python -m api_gw_detect replay --fixtures fixtures/alerts.jsonl --benign fixtures/benign.jsonl
pytest -v
```
