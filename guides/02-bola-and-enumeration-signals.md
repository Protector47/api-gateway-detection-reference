# BOLA and Enumeration Signals

Broken object level authorization (BOLA) is hard to see from a single request. One request for `/v1/orders/3104` looks normal. The pattern across requests is what matters: which IDs, how many, who owns them, and what the gateway returned.

## Signals

1. **Distinct object IDs per actor.** Count distinct `resource_id` values per `actor_id` and route template in a short window. APIGW-001 uses 12 distinct IDs in 5 minutes as a starting point.
2. **Sequential IDs.** Numeric IDs that increase or decrease by a fixed step are a stronger signal than random IDs. Compute the differences between sorted IDs and check how many are equal.
3. **Response mix.** Enumeration usually produces a mix of 200, 403, and 404. A high 404 ratio on object routes from one actor is APIGW-003.
4. **Cross-tenant denials.** If the authorization layer logs `tenant_mismatch`, a denied request with that flag is direct evidence of an attempt to access another tenant's object (APIGW-002).
5. **Collection before access.** Large page sizes and deep pagination on list endpoints (APIGW-004) often come before targeted object access.
6. **Access after revocation.** Requests for an object after sharing or ownership changed (APIGW-005).

## Required telemetry

- Route template, so `/v1/orders/3104` and `/v1/orders/3105` group together.
- `resource_id` extracted from the path or query.
- Stable actor identity: subject, API key ID, or client IP for anonymous routes.
- Response status.
- Caller tenant and object tenant, or a `tenant_mismatch` decision from the authorization service.

Without actor identity, group by token ID or client IP, and accept more false positives from shared egress.

## Baseline and thresholds

- Compute distinct IDs per actor per route per 5 minute window over at least 14 days.
- Use a high percentile (99.5 or above) per route as the starting threshold.
- Separate service accounts. Sync jobs read many objects by design and should be excluded by `actor_type` or an allowlist.
- Track per-route thresholds. A messaging route and an invoice route have very different normal patterns.

## Verification

```bash
python -m api_gw_detect replay --fixtures fixtures/alerts.jsonl --benign fixtures/benign.jsonl
```

In `fixtures/alerts.jsonl`, actor `user-enum-1` reads 15 distinct order IDs in about 2 minutes, and actor `user-bola-2` receives cross-tenant denials. `fixtures/benign.jsonl` includes normal reads and a service sync job that reads 20 objects but is excluded by `actor_type: service`.

## Triage notes

- A confirmed BOLA issue is when a cross-owner request returned 200. Enumeration with only denials is still worth investigating, but the authorization check held.
- Check whether the actor's token shows other anomalies, such as use from new ASNs (APIGW-008).
- Preserve the request IDs for the window so the application team can check object ownership.
