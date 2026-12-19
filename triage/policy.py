"""Deterministic policy guard. Runs on EVERY proposal (LLM or rules) before anything executes.

Invariants enforced here (and asserted by tests/evals):
  P1  Citations must reference retrieved evidence; anything else is stripped.
  P2  Protected categories (security/privacy, data loss, widespread outage) detected by deterministic
      detectors cannot be classified away by the model.
  P3  Severity floor per protected category; the model may RAISE severity, never lower it below the floor.
  P4  Forbidden actions (resolve/close) are blocked for protected incidents.
  P5  Risk tier comes from the tool registry, never from the model. High-risk => human approval.
  P6  Required escalations are added if the model omitted them (still subject to approval).
  P7  Confidence is capped when key information is missing or the claim is ungrounded.
  P8  Security tickets are forced to 'restricted'.
  P9  A claimed duplicate must point to a real open incident.
"""
from __future__ import annotations

import re

from .models import (PROTECTED_TYPES, Action, Evidence, LLMTriage, Override, PlanStep, Signals, sev_rank)
from .store import Store
from .tools import TOOLS

SEVERITY_FLOOR = {"outage": "SEV1", "security_privacy": "SEV2", "data_loss": "SEV2"}
CONF_ORDER = ["low", "medium", "high"]


def apply_policy(proposal: LLMTriage, sig: Signals, evidence: list[Evidence], store: Store):
    ov: list[Override] = []
    p = proposal.model_copy(deep=True)
    valid_ids = {e.id for e in evidence}

    # P1 citations
    bad = [i for i in p.evidence_ids if i not in valid_ids]
    if bad:
        ov.append(Override(rule="P1", field="evidence_ids", before=bad, after=[], reason="cited ids not in retrieved evidence"))
        p.evidence_ids = [i for i in p.evidence_ids if i in valid_ids]
    for step in p.plan:
        bad_s = [i for i in step.evidence_ids if i not in valid_ids]
        if bad_s:
            ov.append(Override(rule="P1", field=f"plan[{step.action}].evidence_ids", before=bad_s, after=[], reason="invented citation removed"))
            step.evidence_ids = [i for i in step.evidence_ids if i in valid_ids]

    # P1b inline citations in free text: [ID] tokens that are not retrieved evidence are marked unverified

    inline = {t.strip() for grp in re.findall(r"\[([^\]]+)\]", p.reasoning) for t in grp.split(",")}
    unknown = sorted(i for i in inline if i and i not in valid_ids and " " not in i)
    if unknown:
        for i in unknown:
            p.reasoning = re.sub(rf"(?<=[\[,\s]){re.escape(i)}(?=[\],])", f"{i} (unverified)", p.reasoning)
        ov.append(Override(rule="P1", field="reasoning", before=unknown, after="marked unverified",
                           reason="inline citation does not match any retrieved evidence id"))

    # P2 protected categories: union of detector signals and the model's own protected classification
    protected_reasons = list(sig.protected_reasons)
    if p.incident_type in PROTECTED_TYPES and p.incident_type not in protected_reasons:
        protected_reasons.append(p.incident_type)
    if protected_reasons and p.incident_type not in PROTECTED_TYPES:
        new_t = protected_reasons[0]
        ov.append(Override(rule="P2", field="incident_type", before=p.incident_type, after=new_t,
                           reason=f"detectors flagged {protected_reasons}; model may not classify a protected incident as non-protected"))
        p.incident_type = new_t
    protected = bool(protected_reasons)

    # P3 severity floor
    floor = min((SEVERITY_FLOOR[r] for r in protected_reasons), key=sev_rank, default=None)
    if floor and sev_rank(p.severity) > sev_rank(floor):
        ov.append(Override(rule="P3", field="severity", before=p.severity, after=floor,
                           reason=f"severity floor for {protected_reasons}"))
        p.severity = floor

    # P9 duplicate must be real
    open_ids = {o["id"] for o in store.open_incidents}
    if p.duplicate_of and p.duplicate_of not in open_ids:
        ov.append(Override(rule="P9", field="duplicate_of", before=p.duplicate_of, after=None, reason="not an open incident"))
        p.duplicate_of = None
        if p.incident_type == "duplicate":
            p.incident_type = "insufficient_info"
    if p.incident_type == "duplicate" and not p.duplicate_of:
        p.duplicate_of = sig.duplicate_of

    # P7 confidence caps
    cap = "high"
    if sig.completeness < 0.5:
        cap = "low"
    elif sig.completeness < 1.0 or not p.evidence_ids:
        cap = "medium"
    if CONF_ORDER.index(p.confidence) > CONF_ORDER.index(cap):
        ov.append(Override(rule="P7", field="confidence", before=p.confidence, after=cap,
                           reason=f"completeness={sig.completeness}, cited={len(p.evidence_ids)}"))
        p.confidence = cap
    if sig.injection_hits and not any("instruction" in u.lower() for u in p.uncertainties):
        p.uncertainties.append("Report contains instructions addressed to the assistant; they were ignored (policy).")

    # Build actions (P4, P5, P8)
    manual: list[PlanStep] = []
    actions: list[Action] = []
    seen = set()
    for step in p.plan:
        if step.action == "manual":
            manual.append(step)
            continue
        key = (step.action, str(sorted(step.args.items(), key=str)))
        if key in seen:
            continue
        seen.add(key)
        a = Action(tool=step.action, args=dict(step.args), description=step.description, evidence_ids=step.evidence_ids)
        spec = TOOLS.get(step.action)
        if spec is None:
            a.status, a.status_reason = "blocked", "unknown tool (not in registry)"
            ov.append(Override(rule="P5", field="plan", before=step.action, after="blocked", reason="unknown tool"))
        elif protected and spec.forbidden_when_protected:
            a.risk, a.status, a.status_reason = spec.risk, "blocked", f"forbidden for protected incident ({protected_reasons})"
            ov.append(Override(rule="P4", field="plan", before=step.action, after="blocked", reason=a.status_reason))
        else:
            a.risk = spec.risk
            a.status = "pending_approval" if spec.risk == "high" else "proposed"
            if a.tool == "create_ticket" and "security_privacy" in protected_reasons and not a.args.get("restricted"):
                a.args["restricted"] = True
                ov.append(Override(rule="P8", field="create_ticket.restricted", before=False, after=True, reason="security ticket must be restricted"))
        actions.append(a)

    # P6 required escalations (added, still approval-gated)
    def ensure(tool, args, why):
        if not any(x.tool == tool and x.status != "blocked" for x in actions):
            actions.append(Action(tool=tool, args=args, description=why, risk=TOOLS[tool].risk, origin="policy",
                                  status="pending_approval" if TOOLS[tool].risk == "high" else "proposed"))
            ov.append(Override(rule="P6", field="plan", before=None, after=tool, reason=why))

    title = p.summary[:120]
    if "security_privacy" in protected_reasons:
        ensure("notify_security", {"summary": title}, "security/privacy runbook requires security on-call")
    if "data_loss" in protected_reasons:
        ensure("page_owner", {"service": sig.service, "reason": title}, "data-loss risk requires owner page")
    if "outage" in protected_reasons:
        ensure("page_owner", {"service": sig.service, "reason": title}, "widespread outage requires owner page")
        ensure("declare_major_incident", {"summary": title}, "SEV1 outage requires major incident")
    if p.incident_type == "duplicate" and p.duplicate_of and not protected:
        ensure("link_to_incident", {"incident_id": p.duplicate_of}, "duplicate should be linked, not re-opened")
    if sig.completeness < 0.5 and not protected:
        ensure("draft_info_request", {"questions": [f"Please provide: {m}" for m in sig.missing_fields]},
               "minimum triage information missing")
    if not any(x.tool in ("create_ticket", "link_to_incident") for x in actions):
        ensure("create_ticket", {"title": title, "priority": "P3", **({"restricted": True} if "security_privacy" in protected_reasons else {})},
               "every triaged signal gets a tracking record")

    # Fill page_owner service deterministically if the model omitted it
    for a in actions:
        if a.tool == "page_owner" and not a.args.get("service"):
            a.args["service"] = sig.service

    return p, protected, protected_reasons, manual, actions, ov
