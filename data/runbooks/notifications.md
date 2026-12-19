# Notifications service (tier 2, owner messaging-team)

## Logging configuration
Debug logging must not be enabled in production. Payload logging must go through the PII redaction filter. Any PII found in logs is a privacy incident: follow the security-privacy runbook. See INC-1987.
