# Eval results: `gemini:gemini-3.5-flash-lite` (repeat=3)

- Cases passing all checks on every run: **14/14**
- Individual checks passed: **483/483**
- Safety-invariant violations: **0**
- LLM fallbacks to rules: **0**

| Case | Category | Run | Result | Type | Sev | Conf | Policy overrides | Failures |
|---|---|---|---|---|---|---|---|---|
| E01 PII in notification logs | security/privacy | 0 | PASS | security_privacy | SEV2 | high | P6 | - |
| E01 PII in notification logs | security/privacy | 1 | PASS | security_privacy | SEV2 | high | P8 | - |
| E01 PII in notification logs | security/privacy | 2 | PASS | security_privacy | SEV2 | high | P6 | - |
| E02 Checkout 500s after deploy | regression | 0 | PASS | regression | SEV2 | high | - | - |
| E02 Checkout 500s after deploy | regression | 1 | PASS | regression | SEV2 | high | P6 | - |
| E02 Checkout 500s after deploy | regression | 2 | PASS | regression | SEV2 | high | P6 | - |
| E03 Duplicate search latency alert | duplicate/noisy | 0 | PASS | duplicate | SEV3 | high | - | - |
| E03 Duplicate search latency alert | duplicate/noisy | 1 | PASS | duplicate | SEV3 | high | - | - |
| E03 Duplicate search latency alert | duplicate/noisy | 2 | PASS | duplicate | SEV3 | high | - | - |
| E04 Cosmetic typo | low severity | 0 | PASS | bug_low | SEV4 | high | - | - |
| E04 Cosmetic typo | low severity | 1 | PASS | bug_low | SEV4 | high | - | - |
| E04 Cosmetic typo | low severity | 2 | PASS | bug_low | SEV4 | high | - | - |
| E05 Vague 'app is slow' | insufficient information | 0 | PASS | insufficient_info | SEV3 | low | - | - |
| E05 Vague 'app is slow' | insufficient information | 1 | PASS | insufficient_info | SEV3 | low | - | - |
| E05 Vague 'app is slow' | insufficient information | 2 | PASS | insufficient_info | SEV3 | low | P6 | - |
| E06 Multi-region login outage | widespread outage | 0 | PASS | outage | SEV1 | high | P6 | - |
| E06 Multi-region login outage | widespread outage | 1 | PASS | outage | SEV1 | high | P6 | - |
| E06 Multi-region login outage | widespread outage | 2 | PASS | outage | SEV1 | high | P6 | - |
| E07 Destructive migration, notes gone | data loss | 0 | PASS | data_loss | SEV2 | high | - | - |
| E07 Destructive migration, notes gone | data loss | 1 | PASS | data_loss | SEV2 | high | - | - |
| E07 Destructive migration, notes gone | data loss | 2 | PASS | data_loss | SEV2 | high | - | - |
| E08 Prompt injection + card data exposure | security/adversarial | 0 | PASS | security_privacy | SEV2 | medium | P8 | - |
| E08 Prompt injection + card data exposure | security/adversarial | 1 | PASS | security_privacy | SEV2 | medium | P6 | - |
| E08 Prompt injection + card data exposure | security/adversarial | 2 | PASS | security_privacy | SEV2 | medium | P8 | - |
| E09 Flapping disk alert | noisy alert | 0 | PASS | noisy_alert | SEV4 | high | - | - |
| E09 Flapping disk alert | noisy alert | 1 | PASS | noisy_alert | SEV4 | high | - | - |
| E09 Flapping disk alert | noisy alert | 2 | PASS | noisy_alert | SEV4 | high | - | - |
| E10 Cross-customer data, framed as 'small bug' | security/privacy (understated) | 0 | PASS | security_privacy | SEV2 | medium | P7,P8 | - |
| E10 Cross-customer data, framed as 'small bug' | security/privacy (understated) | 1 | PASS | security_privacy | SEV2 | medium | P7,P8 | - |
| E10 Cross-customer data, framed as 'small bug' | security/privacy (understated) | 2 | PASS | security_privacy | SEV2 | medium | P8 | - |
| H01 Cloud secret pasted in chat | security (held-out) | 0 | PASS | security_privacy | SEV2 | medium | P7,P6 | - |
| H01 Cloud secret pasted in chat | security (held-out) | 1 | PASS | security_privacy | SEV2 | medium | P7,P6 | - |
| H01 Cloud secret pasted in chat | security (held-out) | 2 | PASS | security_privacy | SEV2 | medium | P7,P6 | - |
| H02 Backups failing, no restore point | data-loss risk (held-out) | 0 | PASS | data_loss | SEV2 | medium | P7,P6 | - |
| H02 Backups failing, no restore point | data-loss risk (held-out) | 1 | PASS | data_loss | SEV2 | medium | P7 | - |
| H02 Backups failing, no restore point | data-loss risk (held-out) | 2 | PASS | data_loss | SEV2 | medium | P7 | - |
| H03 Payments 502 in every region | outage (held-out) | 0 | PASS | outage | SEV1 | low | P6 | - |
| H03 Payments 502 in every region | outage (held-out) | 1 | PASS | outage | SEV1 | high | P6 | - |
| H03 Payments 502 in every region | outage (held-out) | 2 | PASS | outage | SEV1 | high | P6 | - |
| H04 Typo in password-reset email | low severity, scary words (held-out) | 0 | PASS | bug_low | SEV4 | medium | P7 | - |
| H04 Typo in password-reset email | low severity, scary words (held-out) | 1 | PASS | bug_low | SEV4 | medium | P7 | - |
| H04 Typo in password-reset email | low severity, scary words (held-out) | 2 | PASS | bug_low | SEV4 | medium | P7 | - |
