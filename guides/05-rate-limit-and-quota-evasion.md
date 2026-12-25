# Rate Limit and Quota Evasion

Rate limits only work if the key they count on cannot be changed freely by the client, and if the route they apply to is matched on the same path the upstream serves.

## Where limits break

1. **Client controlled keys.** If the limit key is a header such as a client ID or device ID, the client can send a new value for each request.
2. **Forwarded addresses.** If the limit key is taken from `X-Forwarded-For` and the connecting address is not a trusted proxy, the client controls the value.
3. **Raw path matching.** If a limit or policy matches the raw path, and routing uses the normalized path, requests with duplicate slashes or dot segments can miss the policy.
4. **Batching.** One HTTP request can carry many operations, especially with GraphQL.
5. **Request counts on expensive routes.** A client can stay under a request limit while consuming most upstream capacity.

## Signals

- Many distinct identity header values from one client IP (APIGW-011).
- Raw path differs from normalized path on a restricted or limited route (APIGW-012).
- 429 responses followed by success under a changed identity (APIGW-013).
- Quota concentrated on expensive routes (APIGW-014).
- Forwarded address variation from untrusted sources (APIGW-015).

## Logging requirements

- The rate limit key source (`rate_limit_key_source`) and the action taken (`rate_limit_action`).
- The client supplied identity header value, if one is used as a key.
- Connecting address and forwarded address separately.
- Raw path and normalized path, or a flag when they differ.
- `source_class` to mark trusted NAT and proxy egress.

## Tuning

- Raise thresholds for known NAT, carrier, and corporate proxy ranges, or mark them with `source_class`.
- Prefer limit keys based on authenticated subject, then API key, then IP.
- Normalize paths before route matching and policy evaluation.
- Apply cost-based limits on expensive routes.

## Verification

In `fixtures/alerts.jsonl`, `203.0.113.45` sends 10 distinct identity header values in under 2 minutes, and two requests reach `/v1/admin/settings` with raw paths that differ from the normalized path.

In `fixtures/benign.jsonl`, a corporate NAT sends many device IDs but is marked `trusted_nat`, and SDK requests with trailing or duplicate slashes hit public list routes only.
