# Security and privacy

## Scope
PII exposure (emails, phone numbers, addresses), customers seeing other customers' data, leaked credentials or tokens, card data exposure, exploitable vulnerabilities.

## First response
Notify security on-call (@sec-oncall) immediately. Treat as SEV2 minimum until security says otherwise. Open a restricted ticket. Do not discuss details in public channels.

## Containment
Restrict access to affected logs or indices, disable the offending log level or feature flag. Preserve evidence: do NOT delete logs before security approves (legal hold).

## Cross-customer data exposure
Often a caching or session bug. Consider disabling the affected page or cache with owner approval. Record which customers may be affected for notification.
