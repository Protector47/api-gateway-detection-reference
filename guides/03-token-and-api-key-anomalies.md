# Token and API Key Anomalies

Gateway logs can show how credentials are used even when the identity provider does not see every request. The key is to log credential identifiers and states, not the credentials.

## What to log

- `token_id`: the `jti` claim or a fingerprint of the token.
- `token_state`: active, expired, revoked, disabled, or invalid, as decided by the authorizer.
- `api_key_id` and `api_key_type`: server side keys and client side keys behave differently.
- `auth_result`: success or failure.
- `client_ip`, `client_asn`, and `user_agent`.

## Patterns

### Revoked token reuse (APIGW-006)

A revoked or disabled token is presented again. One retry right after logout is common. Continued use, or use from a different IP or ASN than the original session, points to a copied credential.

### Authentication failure bursts (APIGW-007)

Many 401 responses or authorizer failures from one source in a short window. Count distinct targeted accounts as well. Failures followed by a success from the same source deserve priority.

### Token use from multiple networks (APIGW-008)

One `token_id` seen from three or more ASNs within 10 minutes. Mobile users switching networks and privacy relays cause some of this. Combine with user agent changes to reduce noise.

### API key spread (APIGW-009)

A server side key used from many IPs. Client side keys embedded in mobile apps are spread by design, so classify keys at issuance and only apply this check to server side keys.

### Use after rotation (APIGW-010)

An old key keeps appearing after rotation. Often a deployment missed the update. If the source is unknown, review what the old key accessed before rotation.

## Tuning

- Exclude health checks that hit authenticated routes and log 401.
- Keep a list of corporate egress ASNs and relay networks for the ASN jump rule.
- Set grace periods for revocation propagation and key rotation overlap based on actual configuration.
- Alert on credential anomalies together with sensitive route access rather than on every single event for low-risk routes.

## Verification

`fixtures/alerts.jsonl` contains:

- revoked token `tok-revoked-6` and disabled key `key-disabled-6`
- 10 login failures from `198.51.100.77`
- token `tok-replay-08` from three ASNs
- server key `key-leaked-09` from seven IPs

`fixtures/benign.jsonl` contains expired token retries, failing health checks, a mobile user on two ASNs, and a client side key spread across many IPs. None of these should trigger the token rules.
