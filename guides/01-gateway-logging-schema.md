# Gateway Logging Schema

Detections in this repository run on a normalized record. Each gateway logs different field names, so map source logs to the normalized fields before writing rules or running replay.

## Normalized fields

| Field | Type | Meaning |
| --- | --- | --- |
| `ts` | string | Event time, ISO 8601 UTC |
| `gateway` | string | `nginx`, `envoy`, `aws_apigw`, `kong`, or `cloudflare` |
| `request_id` | string | Gateway request identifier |
| `client_ip` | string | Client address after trusted proxy handling |
| `client_asn` | integer | ASN of the client address |
| `source_class` | string | `external`, `trusted_nat`, `trusted_proxy`, or `internal` |
| `method` | string | HTTP method |
| `host` | string | Host header or `:authority` |
| `host_allowed` | boolean | Host matches a configured gateway hostname |
| `path` | string | Path used for routing |
| `raw_path` | string | Path as received |
| `path_normalized` | string | Path after decoding and normalization |
| `path_normalization_changed` | boolean | `raw_path` differs from `path_normalized` |
| `route_class` | string | `object`, `list`, `auth`, `profile`, `admin`, `restricted`, `graphql`, `webhook`, `report`, `health`, `default` |
| `route_exposure` | string | `public` or `internal` |
| `status` | integer | Response status sent to the client |
| `upstream_status` | integer | Status returned by the upstream |
| `upstream_timeout` | boolean | Upstream timed out |
| `upstream_host` | string | Selected upstream or cluster |
| `latency_ms` | integer | Total request duration |
| `response_bytes` | integer | Response body size |
| `user_agent` | string | User agent |
| `actor_id` | string | Authenticated subject, consumer, or key owner |
| `actor_type` | string | `user`, `service`, or `anonymous` |
| `actor_tenant` | string | Tenant of the caller |
| `resource_id` | string | Object ID extracted from the route |
| `resource_tenant` | string | Tenant that owns the object |
| `tenant_mismatch` | boolean | Object tenant differs from caller tenant |
| `auth_type` | string | `jwt`, `oauth`, `api_key`, `mtls`, or `none` |
| `auth_result` | string | `success`, `failure`, or `none` |
| `token_id` | string | Token identifier (jti) or token fingerprint, never the token itself |
| `token_state` | string | `active`, `expired`, `revoked`, `disabled`, or `invalid` |
| `api_key_id` | string | API key identifier, never the key itself |
| `api_key_type` | string | `server` or `client` |
| `rate_limit_action` | string | `allow`, `throttle`, or `reject` |
| `rate_limit_key_source` | string | `subject`, `client_header`, `api_key`, or `ip` |
| `client_identity_header` | string | Value of the client supplied identity header used for limiting |
| `webhook` | boolean | Request is a webhook callback |
| `webhook_sig_valid` | boolean | Signature verification result |
| `webhook_timestamp_skew_s` | integer | Absolute difference between signed timestamp and receiver time |
| `webhook_source_allowed` | boolean | Source is in the provider allowlist |
| `graphql_operation` | string | `query`, `mutation`, `subscription`, or `introspection` |
| `graphql_depth` | integer | Maximum selection depth |
| `graphql_alias_count` | integer | Number of aliased fields |
| `graphql_batch_size` | integer | Operations in the request |

Fields that do not apply to a record are `null`.

## Source mapping

### NGINX

Use a JSON `log_format`. Useful variables:

| Normalized | NGINX variable |
| --- | --- |
| `ts` | `$time_iso8601` |
| `request_id` | `$request_id` |
| `client_ip` | `$remote_addr` (or `$realip_remote_addr` handling) |
| `method` | `$request_method` |
| `host` | `$host` |
| `raw_path` | `$request_uri` |
| `path_normalized` | `$uri` |
| `status` | `$status` |
| `upstream_status` | `$upstream_status` |
| `upstream_host` | `$upstream_addr` |
| `latency_ms` | `$request_time` (seconds, convert to ms) |
| `response_bytes` | `$body_bytes_sent` |
| `user_agent` | `$http_user_agent` |

NGINX decodes and normalizes `$uri`, so `path_normalization_changed` can be derived by comparing `$request_uri` (without the query string) to `$uri`. Identity fields such as `actor_id` and `token_state` usually come from an auth subrequest and can be logged with variables set by that subrequest.

### Envoy

Enable JSON access logs. Common operators:

| Normalized | Envoy operator |
| --- | --- |
| `ts` | `%START_TIME%` |
| `request_id` | `%REQ(X-REQUEST-ID)%` |
| `client_ip` | `%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%` |
| `method` | `%REQ(:METHOD)%` |
| `host` | `%REQ(:AUTHORITY)%` |
| `raw_path` | `%REQ(X-ENVOY-ORIGINAL-PATH?:PATH)%` |
| `path` | `%REQ(:PATH)%` |
| `status` | `%RESPONSE_CODE%` |
| `upstream_host` | `%UPSTREAM_CLUSTER%` |
| `latency_ms` | `%DURATION%` |
| `response_bytes` | `%BYTES_SENT%` |
| Response flags | `%RESPONSE_FLAGS%` |

Map response flag `UT` to `upstream_timeout`. JWT subject, issuer, and token ID can be logged from dynamic metadata set by the JWT authentication filter. Do not log the raw token.

### AWS API Gateway

Access logs support JSON with context variables:

| Normalized | Context variable |
| --- | --- |
| `ts` | `$context.requestTime` |
| `request_id` | `$context.requestId` |
| `client_ip` | `$context.identity.sourceIp` |
| `method` | `$context.httpMethod` |
| `host` | `$context.domainName` |
| `path` | `$context.path` |
| `route_class` | `$context.resourcePath` (route template) |
| `status` | `$context.status` |
| `latency_ms` | `$context.responseLatency` |
| `response_bytes` | `$context.responseLength` |
| `actor_id` | `$context.authorizer.claims.sub` or `$context.authorizer.principalId` |
| `api_key_id` | `$context.identity.apiKeyId` |
| Authorizer error | `$context.authorizer.error` |

`$context.resourcePath` gives the route template, which is useful for grouping object routes without the ID.

### Kong

The HTTP log plugin sends request and response data as JSON:

| Normalized | Kong field |
| --- | --- |
| `ts` | `started_at` (epoch ms) |
| `client_ip` | `client_ip` |
| `method` | `request.method` |
| `host` | `request.headers.host` |
| `path` | `request.uri` |
| `status` | `response.status` |
| `latency_ms` | `latencies.request` |
| `upstream_host` | `upstream_uri` or `service.host` |
| `actor_id` | `authenticated_entity` consumer or credential ID |
| `route_class` | `route.name` |

### Cloudflare

HTTP requests (Logpush `http_requests` dataset):

| Normalized | Cloudflare field |
| --- | --- |
| `ts` | `EdgeStartTimestamp` |
| `request_id` | `RayID` |
| `client_ip` | `ClientIP` |
| `client_asn` | `ClientASN` |
| `method` | `ClientRequestMethod` |
| `host` | `ClientRequestHost` |
| `path` | `ClientRequestPath` |
| `raw_path` | `ClientRequestURI` |
| `status` | `EdgeResponseStatus` |
| `upstream_status` | `OriginResponseStatus` |
| `user_agent` | `ClientRequestUserAgent` |

For GraphQL, use gateway analytics or a Worker that records operation metadata (operation type, depth, alias count, batch size) without logging full query text that may contain personal data. Store a query hash when you need to group identical operations.

## Normalization rules

- Convert all timestamps to UTC ISO 8601.
- Keep route templates separate from concrete paths so object IDs can be extracted into `resource_id`.
- Hash or truncate identifiers if policy requires it, but keep them stable so grouping works.
- Never write bearer tokens, API keys, cookies, or webhook secrets to logs. Log identifiers and states only.
- Record authorization outcomes (`tenant_mismatch`, `token_state`) from the component that made the decision.
