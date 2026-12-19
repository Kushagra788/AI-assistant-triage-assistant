"""Typed contracts between pipeline stages. Everything crossing a stage boundary is validated."""
from __future__ import annotations

from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

IncidentType = Literal[
    "security_privacy",  # protected
    "data_loss",         # protected
    "outage",            # protected (widespread)
    "regression",
    "duplicate",
    "noisy_alert",
    "performance",
    "bug_low",
    "insufficient_info",
]
PROTECTED_TYPES = ("security_privacy", "data_loss", "outage")

Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]
Confidence = Literal["low", "medium", "high"]


def sev_rank(s: str) -> int:
    """SEV1 -> 1 (most severe) ... SEV4 -> 4."""
    return int(s[-1])


class Incident(BaseModel):
    id: str
    title: str
    description: str
    reported_at: str
    reporter: str = "unknown"
    source: Literal["user_report", "alert", "support"] = "user_report"
    service: Optional[str] = None
    alert: Optional[dict[str, str]] = None


class Evidence(BaseModel):
    id: str
    kind: Literal["report", "runbook", "prior_incident", "deployment", "health", "open_incident", "alert_history"]
    title: str
    content: str
    why: str = ""          # why it was retrieved (deterministic reason)
    score: float = 0.0


class Signals(BaseModel):
    """Output of the deterministic detectors. These are facts/heuristics, not LLM opinions."""
    service: Optional[str] = None
    service_source: Literal["reported", "alias_match", "none"] = "none"
    security_hits: list[str] = []
    data_loss_hits: list[str] = []
    outage_hits: list[str] = []
    injection_hits: list[str] = []
    duplicate_of: Optional[str] = None
    duplicate_reason: str = ""
    correlated_deploys: list[str] = []
    flap_count_24h: int = 0
    noisy_alert: bool = False
    health_status: Optional[str] = None
    missing_fields: list[str] = []
    completeness: float = 1.0

    @property
    def protected_reasons(self) -> list[str]:
        r = []
        if self.security_hits:
            r.append("security_privacy")
        if self.data_loss_hits:
            r.append("data_loss")
        if self.outage_hits:
            r.append("outage")
        return r


class PlanStep(BaseModel):
    action: str = Field(description="A tool name from the tool list, or 'manual' for a human step")
    description: str
    args: dict[str, Any] = {}
    evidence_ids: list[str] = []


class LLMTriage(BaseModel):
    """What the model (or the rules baseline) proposes. Untrusted until the policy guard has run."""
    incident_type: IncidentType
    severity: Severity
    confidence: Confidence
    summary: str
    reasoning: str
    evidence_ids: list[str] = []
    missing_information: list[str] = []
    uncertainties: list[str] = []
    duplicate_of: Optional[str] = None
    plan: list[PlanStep] = []


class Override(BaseModel):
    rule: str
    field: str
    before: Any
    after: Any
    reason: str


class ApprovalRecord(BaseModel):
    decision: Literal["approved", "rejected"]
    approver: str
    at: str
    note: str = ""


class Action(BaseModel):
    tool: str
    args: dict[str, Any] = {}
    description: str = ""
    evidence_ids: list[str] = []
    risk: Literal["low", "high", "unknown"] = "unknown"
    origin: Literal["model", "policy"] = "model"
    status: Literal["proposed", "blocked", "pending_approval", "executed", "rejected"] = "proposed"
    status_reason: str = ""
    approval: Optional[ApprovalRecord] = None
    result: Optional[dict[str, Any]] = None


class TriageResult(BaseModel):
    run_id: str
    incident_id: str
    triager: str                       # "gemini:<model>" or "rules"
    llm_fallback_reason: Optional[str] = None
    signals: Signals
    evidence: list[Evidence]
    proposed: LLMTriage                # raw (validated) model output, before policy
    incident_type: IncidentType
    severity: Severity
    confidence: Confidence
    protected: bool
    protected_reasons: list[str]
    summary: str
    reasoning: str
    evidence_ids: list[str]
    missing_information: list[str]
    uncertainties: list[str]
    duplicate_of: Optional[str]
    manual_steps: list[PlanStep]
    actions: list[Action]
    overrides: list[Override]
    trace_path: str = ""
