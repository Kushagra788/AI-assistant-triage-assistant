"""Human approval gate. High-risk actions execute ONLY with an ApprovalRecord whose decision is 'approved'."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from .models import Action, ApprovalRecord


def _now():
    return datetime.now(timezone.utc).isoformat()


def interactive_approver(approver: str) -> Callable[[Action, str], ApprovalRecord]:
    def ask(action: Action, context: str) -> ApprovalRecord:
        print(f"\n  APPROVAL REQUIRED  [{action.risk.upper()}]  {action.tool} {action.args}")
        print(f"    why: {action.description}")
        if action.evidence_ids:
            print(f"    evidence: {', '.join(action.evidence_ids)}")
        while True:
            ans = input("    approve? [y]es / [n]o: ").strip().lower()
            if ans in ("y", "yes", "n", "no"):
                break
        note = input("    note (optional): ").strip()
        return ApprovalRecord(decision="approved" if ans.startswith("y") else "rejected", approver=approver, at=_now(), note=note)
    return ask


def scripted_approver(decision: str, approver: str = "scripted") -> Callable[[Action, str], ApprovalRecord]:
    """For evals/demos: deny-all (default for evals) or approve-all. Still produces an explicit record."""
    assert decision in ("approved", "rejected")
    return lambda action, context: ApprovalRecord(decision=decision, approver=approver, at=_now(), note="scripted")
