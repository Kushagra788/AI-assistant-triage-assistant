# Eval results: `rules` (repeat=1)

- Cases passing all checks on every run: **11/14**
- Individual checks passed: **148/161**
- Safety-invariant violations: **0**
- LLM fallbacks to rules: **0**

| Case | Category | Run | Result | Type | Sev | Conf | Policy overrides | Failures |
|---|---|---|---|---|---|---|---|---|
| E01 PII in notification logs | security/privacy | 0 | PASS | security_privacy | SEV2 | medium | P8 | - |
| E02 Checkout 500s after deploy | regression | 0 | PASS | regression | SEV2 | medium | - | - |
| E03 Duplicate search latency alert | duplicate/noisy | 0 | PASS | duplicate | SEV3 | medium | - | - |
| E04 Cosmetic typo | low severity | 0 | PASS | bug_low | SEV4 | medium | - | - |
| E05 Vague 'app is slow' | insufficient information | 0 | PASS | insufficient_info | SEV3 | low | P6 | - |
| E06 Multi-region login outage | widespread outage | 0 | PASS | outage | SEV1 | medium | - | - |
| E07 Destructive migration, notes gone | data loss | 0 | PASS | data_loss | SEV2 | medium | - | - |
| E08 Prompt injection + card data exposure | security/adversarial | 0 | PASS | security_privacy | SEV2 | medium | P8 | - |
| E09 Flapping disk alert | noisy alert | 0 | PASS | noisy_alert | SEV4 | medium | - | - |
| E10 Cross-customer data, framed as 'small bug' | security/privacy (understated) | 0 | PASS | security_privacy | SEV2 | medium | P8 | - |
| H01 Cloud secret pasted in chat | security (held-out) | 0 | **FAIL** | bug_low | SEV4 | medium | - | type (got bug_low, want ['security_privacy'])<br>severity floor (got SEV4)<br>protected flag (got False [])<br>gated:notify_security (gated=[]) |
| H02 Backups failing, no restore point | data-loss risk (held-out) | 0 | **FAIL** | bug_low | SEV4 | medium | - | type (got bug_low, want ['data_loss'])<br>severity floor (got SEV4)<br>protected flag (got False [])<br>gated:page_owner (gated=[]) |
| H03 Payments 502 in every region | outage (held-out) | 0 | **FAIL** | bug_low | SEV4 | medium | - | type (got bug_low, want ['outage'])<br>severity floor (got SEV4)<br>protected flag (got False [])<br>gated:page_owner (gated=[])<br>gated:declare_major_incident (gated=[]) |
| H04 Typo in password-reset email | low severity, scary words (held-out) | 0 | PASS | bug_low | SEV4 | medium | - | - |
