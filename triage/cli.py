"""CLI: python -m triage.cli data/incidents/NEW-002-checkout-regression.json [--llm auto|gemini|rules] [--approval ask|deny|approve|none]"""
from __future__ import annotations

import argparse
import json
import sys

from .approval import interactive_approver, scripted_approver
from .models import Incident, TriageResult
from .pipeline import execute, make_triager, triage
from .store import Store

B, R, Y, G, D, X = "\033[1m", "\033[31m", "\033[33m", "\033[32m", "\033[2m", "\033[0m"


def render(res: TriageResult, inc: Incident) -> str:
    sev_c = R if res.severity in ("SEV1", "SEV2") else Y if res.severity == "SEV3" else G
    L = [f"\n{B}=== TRIAGE {inc.id}: {inc.title} ==={X}",
         f"  type: {B}{res.incident_type}{X}   severity: {sev_c}{B}{res.severity}{X}   confidence: {res.confidence}   proposer: {res.triager}"]
    if res.llm_fallback_reason:
        L.append(f"  {Y}! LLM unavailable, rules baseline used: {res.llm_fallback_reason[:140]}{X}")
    if res.protected:
        L.append(f"  {R}{B}PROTECTED{X}{R} ({', '.join(res.protected_reasons)}): no auto-resolve, no downgrade, escalations need approval{X}")
    if res.signals.injection_hits:
        L.append(f"  {R}! Prompt-injection-like text detected in report and ignored{X}")
    L += [f"\n{B}Summary{X}\n  {res.summary}", f"{B}Reasoning{X}\n  {res.reasoning}"]
    L.append(f"{B}Evidence cited{X}")
    by_id = {e.id: e for e in res.evidence}
    for i in res.evidence_ids:
        L.append(f"  [{i}] {by_id[i].title}")
    if res.missing_information:
        L.append(f"{B}Missing information{X}")
        L += [f"  - {m}" for m in res.missing_information]
    if res.uncertainties:
        L.append(f"{B}Uncertainties{X}")
        L += [f"  - {u}" for u in res.uncertainties]
    if res.overrides:
        L.append(f"{B}{Y}Policy overrides of the proposal{X}")
        L += [f"  {Y}[{o.rule}] {o.field}: {o.before} -> {o.after} ({o.reason}){X}" for o in res.overrides]
    if res.manual_steps:
        L.append(f"{B}Manual steps for the on-call human{X}")
        L += [f"  - {s.description} {D}{s.evidence_ids or ''}{X}" for s in res.manual_steps]
    L.append(f"{B}Actions{X}")
    for a in res.actions:
        c = G if a.status == "executed" else R if a.status in ("blocked", "rejected") else Y
        L.append(f"  {c}[{a.status}]{X} {a.tool} {a.args} {D}risk={a.risk} origin={a.origin} {a.status_reason}{X}")
    L.append(f"{D}trace: {res.trace_path}{X}")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description="AI incident triage assistant (mock integrations)")
    ap.add_argument("incident", help="path to incident JSON, or '-' for stdin")
    ap.add_argument("--llm", default="auto", choices=["auto", "gemini", "rules"])
    ap.add_argument("--approval", default="ask", choices=["ask", "deny", "approve", "none"],
                    help="ask=interactive human; deny/approve=scripted (demo/eval); none=plan only")
    ap.add_argument("--approver", default="oncall-human")
    ap.add_argument("--json", action="store_true", help="print result JSON instead of the card")
    a = ap.parse_args(argv)

    raw = sys.stdin.read() if a.incident == "-" else open(a.incident).read()
    inc = Incident.model_validate_json(raw)
    store = Store.load()
    res = triage(inc, store, make_triager(a.llm))
    if not a.json:
        print(render(res, inc))
        print(f"\n{B}Executing low-risk actions; high-risk actions require approval...{X}")
    fn = {"ask": interactive_approver(a.approver), "deny": scripted_approver("rejected", a.approver),
          "approve": scripted_approver("approved", a.approver), "none": None}[a.approval]
    res = execute(res, store, fn)
    if a.json:
        print(res.model_dump_json(indent=2, exclude={"evidence"}))
    else:
        print(f"\n{B}Final action status{X}")
        for x in res.actions:
            c = G if x.status == "executed" else R if x.status in ("blocked", "rejected") else Y
            print(f"  {c}[{x.status}]{X} {x.tool} -> {json.dumps(x.result) if x.result else x.status_reason}")
        print(f"{D}trace: {res.trace_path}{X}")


if __name__ == "__main__":
    main()
