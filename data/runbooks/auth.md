# Auth service (tier 1, owner identity-team)

## Login failures across regions
Check identity provider status and signing certificate expiry first. If failures span multiple regions, declare a major incident and update the status page. See INC-2102.

## Rollback guidance
Auth rollbacks invalidate active sessions; require incident commander approval. Do not roll back unless a recent auth deploy is correlated with onset.
