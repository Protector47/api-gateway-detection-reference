# Webhook and Callback Verification

Webhook receivers accept requests from outside parties and often trigger state changes. Gateway and receiver logs should record the verification result for every callback.

## Checks a receiver should perform

1. **Signature.** Verify the signature over the raw body with the shared secret or provider public key.
2. **Timestamp.** Reject callbacks whose signed timestamp is outside a tolerance, usually a few minutes.
3. **Source.** Optionally check that the source IP or ASN belongs to the provider.
4. **Deduplication.** Process each event ID once.

Log the outcome of each check. Do not log secrets or full signatures.

## Signals

- Burst of signature failures from one source (APIGW-021).
- Valid signature with a timestamp far outside tolerance (APIGW-022).
- Source outside the provider allowlist (APIGW-023).
- Duplicate event IDs processed more than once (APIGW-024).
- Callback registration pointing to unexpected destinations (APIGW-025).

## Interpreting failures

A single signature failure is often configuration drift: a rotated secret, or middleware that changed the body. A burst from an unknown source is more likely forged callbacks.

A valid signature with an old timestamp means the callback was signed by someone holding the secret at some point, and was delivered late. Check for an earlier accepted callback with the same event ID.

## Tuning

- Count signature failures per source and provider in 5 minute windows.
- Keep provider source ranges as a managed list.
- Record whether a duplicate was ignored or processed.

## Verification

`fixtures/alerts.jsonl` includes six signature failures from `192.0.2.201` and two callbacks with valid signatures and skew above 3600 seconds.

`fixtures/benign.jsonl` includes valid callbacks, one isolated signature failure, and a late retry with skew of 240 seconds.
