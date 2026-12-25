# Security Policy

This repository holds defensive detection references, Sigma rules, synthetic gateway log fixtures, and offline validation tooling. It does not contain offensive tooling.

## Supported versions

Only the `main` branch is maintained.

## Reporting

If you find a security issue in the Python tooling, or a rule defect that causes missed detections:

1. Open a private security advisory on GitHub for `Protector47/api-gateway-detection-reference`, or contact the maintainer through [protector47.com](https://www.protector47.com/).
2. Include the affected file, steps to reproduce, and a minimal synthetic record if relevant.
3. Do not include real logs, tokens, API keys, or customer identifiers.

Reports are handled on a best-effort basis. Fixes land on `main` with regression fixtures where applicable.
