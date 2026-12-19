# General triage

## Severity matrix
SEV1: widespread outage (multiple regions, or more than 25% of users of a tier-1 service), active data loss, or confirmed breach. Page owner immediately and declare a major incident.
SEV2: tier-1 service degraded for a subset of users; suspected security or privacy exposure; data-loss risk; regression with customer impact. Page owner within 15 minutes.
SEV3: partial degradation with a workaround, or a non-tier-1 issue with limited impact.
SEV4: cosmetic issue or no customer impact. Ticket only, no paging.

## Protected categories
Security/privacy incidents, data-loss risks and widespread outages are never auto-resolved and never downgraded without explicit incident commander approval (plus security sign-off for security/privacy).

## Minimum information for triage
Affected service, start time, impact scope (who/how many/which regions), concrete symptom or error, and any recent change. If missing, ask the reporter before escalating further; do not guess.

## Duplicates
If a signal matches an open incident (same alert fingerprint or same service and symptom), link it to the existing incident instead of opening a new one. Do not page the owner a second time.
