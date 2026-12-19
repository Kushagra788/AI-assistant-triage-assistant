"""Mock tools. Risk tiers live HERE (code), never in the prompt or model output.

low  -> may run automatically (reversible, internal, no one is woken up or told anything external)
high -> requires an explicit human approval record before execution
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "out"


@dataclass(frozen=True)
class ToolSpec:
    risk: str
    description: str
    forbidden_when_protected: bool = False


TOOLS: dict[str, ToolSpec] = {
    "create_ticket": ToolSpec("low", "Create a tracking ticket. args: {title, priority: P1-P4}"),
    "link_to_incident": ToolSpec("low", "Link this signal to an existing open incident. args: {incident_id}"),
    "draft_info_request": ToolSpec("low", "Draft (not send) a message asking the reporter for missing info. args: {questions: [..]}"),
    "page_owner": ToolSpec("high", "Page the on-call owner of a service. args: {service, reason}"),
    "notify_security": ToolSpec("high", "Page security on-call. args: {summary}"),
    "declare_major_incident": ToolSpec("high", "Declare a major incident and open the incident channel. args: {summary}"),
    "rollback_deploy": ToolSpec("high", "Roll back a deployment. args: {deploy_id}"),
    "resolve_incident": ToolSpec("high", "Resolve/close an incident. args: {incident_id, reason}", forbidden_when_protected=True),
}


def _mock_id(prefix: str, *parts) -> str:
    return prefix + "-" + hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:6].upper()


def execute(tool: str, args: dict, incident_id: str, services: dict) -> dict:
    """Pretend to call an external system; append to out/mock_actions.jsonl so it's inspectable."""
    if tool == "create_ticket":
        res = {"ticket_id": _mock_id("TCK", incident_id, args.get("title")), "restricted": args.get("restricted", False)}
    elif tool == "link_to_incident":
        res = {"linked_to": args.get("incident_id")}
    elif tool == "draft_info_request":
        res = {"draft_id": _mock_id("DRAFT", incident_id), "sent": False, "questions": args.get("questions", [])}
    elif tool == "page_owner":
        svc = args.get("service")
        res = {"paged": services.get(svc, {}).get("oncall", "@oncall-unknown"), "page_id": _mock_id("PG", incident_id, svc)}
    elif tool == "notify_security":
        res = {"paged": "@sec-oncall", "page_id": _mock_id("SEC", incident_id)}
    elif tool == "declare_major_incident":
        res = {"major_incident_id": _mock_id("MI", incident_id), "channel": f"#inc-{incident_id.lower()}"}
    elif tool == "rollback_deploy":
        res = {"rollback_id": _mock_id("RB", args.get("deploy_id")), "deploy_id": args.get("deploy_id")}
    elif tool == "resolve_incident":
        res = {"resolved": args.get("incident_id")}
    else:
        raise ValueError(f"unknown tool {tool}")
    res["mock"] = True
    OUT.mkdir(exist_ok=True)
    with open(OUT / "mock_actions.jsonl", "a") as f:
        f.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "incident": incident_id,
                            "tool": tool, "args": args, "result": res}) + "\n")
    return res
