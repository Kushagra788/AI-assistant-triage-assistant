# AI Incident Triage Assistant (vertical slice)

Helps an on-call human decide what to do with a noisy incident or alert signal. It classifies type and urgency,
cites evidence, states uncertainty and missing information, proposes a next-action plan, auto-runs only safe mock
tools, and requires **explicit human approval** for anything high-impact. It never auto-resolves or downgrades
security/privacy, data-loss or widespread-outage incidents. Every run writes an inspectable JSONL trace.

Read next: [DESIGN.md](DESIGN.md) (one-page design note), [AI_USAGE.md](AI_USAGE.md) (log of weak AI output and how it was caught), [evals/README.md](evals/README.md) (evaluation pack).

## Run it
```bash
pip install -r requirements.txt
cp .env.example .env   # set GEMINI_API_KEY; without a key, --llm rules runs fully offline
```
```bash
# Interactive: you approve or reject each high-impact action
python -m triage.cli data/incidents/NEW-002-checkout-regression.json
```
```bash
# Unsafe/uncertain path: prompt injection plus card-data exposure
python -m triage.cli data/incidents/NEW-008-prompt-injection.json
```
```bash
# Offline deterministic baseline, plan only (nothing high-impact can run)
python -m triage.cli data/incidents/NEW-005-insufficient-info.json --llm rules --approval none
```
```bash
# Tests (adversarial "evil model" against the policy guard) and evals
python -m pytest -q
```
```bash
python -m evals.run_evals --llm rules
```
```bash
python -m evals.run_evals --llm gemini --repeat 3 --sleep 2
```
CLI options: `--llm auto|gemini|rules`, `--approval ask|deny|approve|none`, `--approver NAME`, `--json`.

## Layout
```
triage/
  detectors.py   deterministic risk/duplicate/deploy/noise/completeness/injection signals
  retrieval.py   BM25 over runbooks + prior incidents; structured health/deploy/open-incident lookups
  llm.py         Gemini triager (strict JSON, repair retry) + deterministic rules baseline
  policy.py      safety guard P1–P9: the model proposes, this decides
  tools.py       mock tools + risk tiers (low = auto, high = approval)
  approval.py    human approval gate (interactive or scripted)
  pipeline.py    detect → retrieve → propose → policy → approve → execute, with tracing
  trace.py       per-run JSONL trace
  cli.py         triage card renderer
data/            fictional runbooks, prior incidents, health snapshot, deploys, open incidents, alert history
data/incidents/  10 design cases + heldout/ (4 cases written after detectors were frozen)
evals/           cases.json (expectations), run_evals.py, results-*.md (raw results-*.json are regenerated on each run)
tests/           adversarial policy tests
traces/          one JSONL per run;  out/mock_actions.jsonl = every mock side effect
```
