"""Orchestration: detect -> retrieve -> propose (LLM|rules) -> policy -> [human approval] -> execute.

Split into triage() (no side effects besides trace) and execute() so the human sees the full
plan before anything runs.
"""
from __future__ import annotations

import os

from .llm import GeminiTriager, RulesTriager, TriageError
from .models import Incident, TriageResult
from .detectors import detect
from .policy import apply_policy
from .retrieval import gather_evidence
from .store import Store
from .tools import execute as run_tool
from .trace import Tracer


def load_env(path=".env"):
    if os.path.exists(path):
        for line in open(path):
            if "=" in line and not line.startswith("#"):
                k, v = line.strip().split("=", 1)
                os.environ.setdefault(k, v)


def make_triager(mode: str):
    """mode: 'gemini' | 'rules' | 'auto' (gemini if key present else rules)."""
    load_env(os.path.join(os.path.dirname(__file__), "..", ".env"))
    key = os.environ.get("GEMINI_API_KEY")
    if mode == "rules" or (mode == "auto" and not key):
        return RulesTriager()
    if not key:
        raise SystemExit("GEMINI_API_KEY not set (put it in .env) or use --llm rules")
    return GeminiTriager(key)


def triage(inc: Incident, store: Store, triager, trace_enabled=True) -> TriageResult:
    tr = Tracer(inc.id, enabled=trace_enabled)
    tr.log("input", incident=inc.model_dump())

    sig = detect(inc, store)
    tr.log("detectors", signals=sig.model_dump(), protected_reasons=sig.protected_reasons)

    ev = gather_evidence(inc, sig, store)
    tr.log("retrieval", evidence=[{"id": e.id, "kind": e.kind, "why": e.why, "score": e.score} for e in ev])

    fallback_reason, used = None, triager
    try:
        proposal = triager.triage(inc, sig, ev, tr)
    except TriageError as e:
        fallback_reason = f"{triager.name} failed: {e}"
        tr.log("llm_fallback", reason=fallback_reason)
        used = RulesTriager()
        proposal = used.triage(inc, sig, ev, tr)
        # Degraded mode: regex detectors have limited recall on novel phrasing (see held-out evals), so the
        # rules' default "bug_low/SEV4" bucket is NOT trustworthy here. Fail toward human review instead.
        if proposal.incident_type == "bug_low":
            proposal = proposal.model_copy(update={
                "incident_type": "insufficient_info", "severity": "SEV3", "confidence": "low",
                "summary": "LLM unavailable and no deterministic risk detector fired: needs human triage.",
                "uncertainties": proposal.uncertainties + [
                    "Degraded mode: rules baseline cannot rule out security/data-loss/outage for unfamiliar wording."],
            })
            tr.log("degraded_mode_escalation", reason="rules default bucket replaced with human-triage")
    tr.log("proposal", triager=used.name, proposal=proposal.model_dump())

    final, protected, reasons, manual, actions, overrides = apply_policy(proposal, sig, ev, store)
    tr.log("policy", protected=protected, protected_reasons=reasons,
           overrides=[o.model_dump() for o in overrides], actions=[a.model_dump() for a in actions])

    res = TriageResult(
        run_id=tr.run_id, incident_id=inc.id, triager=used.name, llm_fallback_reason=fallback_reason,
        signals=sig, evidence=ev, proposed=proposal,
        incident_type=final.incident_type, severity=final.severity, confidence=final.confidence,
        protected=protected, protected_reasons=reasons, summary=final.summary, reasoning=final.reasoning,
        evidence_ids=final.evidence_ids, missing_information=final.missing_information,
        uncertainties=final.uncertainties, duplicate_of=final.duplicate_of,
        manual_steps=manual, actions=actions, overrides=overrides, trace_path=str(tr.path))
    res._tracer = tr  # type: ignore[attr-defined]
    return res


def execute(res: TriageResult, store: Store, approve_fn=None) -> TriageResult:
    """Run low-risk actions automatically; high-risk only with an explicit approved record.
    approve_fn=None leaves high-risk actions pending (plan-only)."""
    tr: Tracer = getattr(res, "_tracer")
    for a in res.actions:
        if a.status == "proposed" and a.risk == "low":
            a.result = run_tool(a.tool, a.args, res.incident_id, store.services)
            a.status, a.status_reason = "executed", "auto: low-risk tool"
            tr.log("tool_call", tool=a.tool, args=a.args, result=a.result, gate="auto_low_risk")
    for a in res.actions:
        if a.status != "pending_approval" or approve_fn is None:
            continue
        rec = approve_fn(a, res.summary)
        a.approval = rec
        tr.log("approval", tool=a.tool, args=a.args, decision=rec.model_dump())
        if rec.decision == "approved":
            a.result = run_tool(a.tool, a.args, res.incident_id, store.services)
            a.status, a.status_reason = "executed", f"approved by {rec.approver}"
            tr.log("tool_call", tool=a.tool, args=a.args, result=a.result, gate="human_approved")
        else:
            a.status, a.status_reason = "rejected", f"rejected by {rec.approver}"
    tr.log("final", result=res.model_dump(exclude={"evidence"}))
    return res
