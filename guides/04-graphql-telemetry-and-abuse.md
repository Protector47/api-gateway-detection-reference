# GraphQL Telemetry and Abuse

GraphQL usually runs behind one HTTP route, often `POST /graphql`. Request counts, paths, and status codes say little about what happened. The gateway or GraphQL server needs to record operation metadata.

## Useful metadata

| Field | Why it matters |
| --- | --- |
| `graphql_operation` | Separates queries, mutations, subscriptions, and introspection |
| Operation name or query hash | Groups identical operations without storing query text |
| `graphql_depth` | Deep nesting multiplies resolver work |
| `graphql_alias_count` | Aliases repeat resolvers inside one request |
| `graphql_batch_size` | Batched operations count as one HTTP request |
| Resolver cost, if available | Better measure of load than request count |
| Response errors | Authorization errors inside a 200 response |

GraphQL often returns HTTP 200 even when operations fail authorization. If the gateway can log the number of errors in the response, use it for BOLA and function-level checks.

## Patterns

### Depth (APIGW-016)

Queries that nest through related objects many levels deep. Set the detection threshold at the enforced maximum depth. Internal tools may legitimately use deeper queries; allowlist them by operation hash.

### Alias amplification (APIGW-017)

The same field repeated under many aliases. This is a problem when the field is expensive or performs authentication, because request-count limits see one request.

### Batching (APIGW-018)

An array of operations in one request. Count operations, not HTTP requests, in rate limits. Mobile clients batch a few queries on startup, so set the threshold above normal batch sizes.

### Introspection spikes (APIGW-019)

Introspection from customer or anonymous identities in production. Developer tooling is the usual false positive.

### Sensitive mutation bursts (APIGW-020)

Many state-changing mutations from one actor in a short window.

## Privacy

Query text and variables can contain personal data, tokens, or search terms. Prefer operation names, hashes, and computed metrics. If query text must be stored for investigation, restrict access and retention.

## Verification

`fixtures/alerts.jsonl` includes:

- a query with `graphql_depth` 16
- a query with `graphql_alias_count` 40
- a batch with `graphql_batch_size` 25

`fixtures/benign.jsonl` includes normal queries with depth up to 6, up to 3 aliases, batches up to 3, and one introspection from developer tooling.
