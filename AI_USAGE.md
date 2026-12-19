# AI verification log

## Where AI was used
| Area | How | How it was verified |
|---|---|---|
| Building the code | An AI coding assistant drafted modules from a plan I specified (architecture, invariants, tool tiers) | Read every file; adversarial unit tests; eval pack; manual CLI runs on every case |
| Synthetic data | AI drafted runbooks, incidents and prior incidents to my case list | Checked each case contains the signal it is meant to test, plus confounders (e.g. a web-app deploy before the typo case; auth outage visible while triaging "app is slow") |
| Runtime triage | Gemini (`gemini-3.5-flash-lite`, temp 0, JSON) proposes classification and plan | Policy guard and evals (below) |

## Weak AI output found, and the fix

| # | Observed | Where found | Fix |
|---|---|---|---|
| 1 | Model classified a destructive migration (column dropped, notes gone) as `regression`, which is not protected | First Gemini eval pass (E07 run 0), `P2` override; did not recur in the final 42 runs, but the guard must not depend on that | P2 already forces protected type from detectors; kept as evidence for the "union" design |
| 2 | Model invented a citation `RB-security-privacy#severity-matrix` (real section lives in `general-triage`) | Eval E08 trace, `P1` | P1 strips non-existent IDs; inline `[ID]` checks added after #3 |
| 3 | Model cited IDs inline in `reasoning` that were never retrieved (`[untrusted_incident_report]`, `[security_hits]`). The original guard only checked the `evidence_ids` list | Manual reading of CLI output for NEW-010 | Added P1b inline-citation check; made the report itself citable by ID; prompt says detector names aren't evidence. Runs needing a P1 override fell from 10 of 30 to 0 of 30 (0 of 42 in the final 14-case run) |
| 4 | Model frequently omitted a tracking ticket, didn't restrict security tickets, and claimed "high" confidence despite unknown start time | Policy-override column in eval results | P6, P8 and P7 enforce these deterministically; no prompt-only fix relied on |
| 5 | `gemini-3.5-flash` took 60–170 s per call (even trivial prompts); `gemini-2.5-flash` returned 404 for new users | Trace `t_ms` timings | Default to `flash-lite` (2–4 s), configurable via `GEMINI_MODEL` |
| 6 | API returned 429 (quota) and 503 (overload) during evals | Eval summary fallback counter | Backoff with longer waits for 429; rules fallback; eval report labels fallback runs so they don't count as LLM passes silently |
| 7 | **My own** regex detectors overfit to the cases I wrote: rules-only failed 3 of 4 held-out cases (leaked AWS key → SEV4 bug) | Held-out eval set | Did **not** tune regexes to the held-out set (that would destroy its value). Instead: protection = detectors ∪ model, and degraded mode fails toward "needs human triage" |
| 8 | The rules baseline's free-text reasoning used Python list syntax, which the inline-citation check misread as citations | Rules eval showing spurious P1 | Fixed formatting; a reminder that checks need their own false-positive review |

## What I would not delegate to the model
Risk tiers, severity floors, approval gating, citation validity and whether an incident is protected. All of these are
in plain code with tests, so a prompt change or model swap cannot weaken them.
