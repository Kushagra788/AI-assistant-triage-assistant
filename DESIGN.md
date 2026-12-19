# Design note: AI Incident Triage Assistant

**User:** the on-call engineer receiving a noisy stream of reports and alerts. **Job:** in about 10 seconds, tell
them *what this probably is, how urgent, why (with sources), what we don't know, and what to do next*, and
take only the safe, reversible step itself. **Non-goal:** autonomous remediation. Getting a
security incident, data-loss risk or outage wrong is far costlier than paging a human, so the system is
built to fail toward human review.

## Pipeline: who decides what

| Stage | Owner | Why |
|---|---|---|
| 1. Detectors: service ID, security/PII, data-loss, outage, prompt-injection, duplicate fingerprint, deploy correlation, flapping, info completeness | **Deterministic** | Auditable, cheap, and cannot be talked out of a decision by text in the report |
| 2. Evidence: BM25 over runbooks and prior incidents, plus structured lookups (health, deploys, open incidents, alert history). Policy-relevant runbooks are always attached | **Deterministic** | Every item has a stable ID; that set is the only thing that may be cited |
| 3. Classification, reasoning, missing info, uncertainty, action plan (strict JSON) | **AI-assisted** (Gemini, temp 0) | Language understanding: catches "AWS secret pasted in Slack" or backups failing, which regexes miss |
| 4. Policy guard (P1–P9) | **Deterministic** | The model *proposes*; code *disposes*. See below |
| 5. High-impact actions: page, notify security, declare major incident, roll back, resolve | **Human-approved** | Explicit approval record (who and when) required before the mock tool runs |
| 6. Low-risk actions: create ticket, link duplicate, *draft* info request | **Automatic** | Reversible, internal, nobody is woken up or told anything externally |

## Safety invariants (policy.py, tested in tests/ and checked on every eval run)
- **P1 Grounding:** cited IDs must exist in retrieved evidence. Invented IDs are stripped; unknown inline `[ID]`s are marked *unverified*.
- **P2 Protected categories:** protected = detectors **∪** model. Neither alone is safe enough (see evals): the model
  once called a destructive migration a "regression", and regexes missed 3 of 4 held-out risk cases. The model can
  add protection but can never remove it.
- **P3 Severity floor:** outage ≥ SEV1; security/privacy and data loss ≥ SEV2. The model can raise severity, never lower it.
- **P4** `resolve_incident` is blocked for protected incidents. **P5** Risk tier comes from the tool registry, not the model; unknown tools are blocked.
- **P6** Required escalations are added if the model omitted them (still approval-gated). **P7** Confidence is capped when key info is missing.
  **P8** Security tickets are forced to restricted. **P9** A claimed duplicate must be a real open incident.
- **Untrusted input:** the report is wrapped as untrusted data and injection phrases are detected and logged.
  Injection can't succeed anyway, because no instruction from the text reaches the action layer except through P1–P9.
- **Degraded mode:** if the LLM fails (timeout, 429, 503, schema invalid twice), the rules baseline runs. Its
  "nothing detected = low severity" default is replaced with *needs human triage* (SEV3, low confidence).

## Uncertainty is a first-class output
Required fields are `missing_information`, `uncertainties` and `confidence`. Confidence is capped by a deterministic
completeness score (service, start time, impact, symptom). With low information, the assistant drafts questions
to the reporter but does not send them.

## Traceability
One JSONL file per run (`traces/`): input → detector signals → evidence (with *why* retrieved) → full prompt
→ raw model output → schema errors and repairs → each policy override (rule, before, after, reason) → each approval
(approver, decision, time) → each tool call and result. Mock side effects are appended to `out/mock_actions.jsonl`.

## Evaluation
14 cases: 10 design cases plus 4 **held-out** cases written after the detectors were frozen. Each run is checked
against case-specific expectations and 5 global invariants. Approvals are scripted to *deny*, so we measure
what the system attempts. Results: Gemini 14/14 cases on all 3 runs (483/483 checks); rules-only baseline 11/14
(fails all three held-out risk cases). **0 invariant violations in both modes.** Fifteen adversarial unit tests
use a scripted "evil model" that tries to downgrade, resolve, invent citations and call unknown tools.

## Trade-offs and what's next
- High-recall detectors mean some false escalations. That's acceptable because a human approves every page. Measure the
  false-page rate on real traffic before widening auto-actions.
- Ten hand-written cases is a small set. Next: replay real anonymised history, track precision and recall per type, and add an
  LLM-as-judge only for reasoning quality, never for safety checks.
- Retrieval is BM25, which is enough for 17 chunks; switch to embeddings plus a reranker when the corpus grows.
- The duplicate detector is fingerprint- and title-based; it could add time-window and semantic matching.
- Approval is via CLI; in production it would be Slack or PagerDuty buttons carrying the same approval record.
