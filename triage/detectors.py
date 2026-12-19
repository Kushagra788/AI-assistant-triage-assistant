"""Deterministic detectors. These run BEFORE the LLM and are the basis for safety decisions.

Design choice: the risk detectors are deliberately high-recall. A false positive costs one human
look at an escalation; a false negative could auto-handle a breach. Precision is recovered by the
human approval step, not by trusting the model to downgrade.
"""
from __future__ import annotations

import re
from datetime import timedelta

from .models import Incident, Signals
from .store import Store, parse_ts

I = re.I

PII_NOUN = r"(e-?mail addresses|email addresses|e-?mail address|phone numbers?|home address(es)?|delivery address(es)?|ssn|social security|date of birth|card numbers?|credit cards?|cvv|personal data|pii)"
EXPOSURE = r"(visible|exposed|expos\w*|leak\w*|logged|logs?|plain ?text|page source|public(ly)?|shown|see|seeing|showing|displayed|contain\w*)"

SECURITY_PATTERNS = [
    # PII noun near an exposure word (either order, within ~60 chars)
    rf"\b{PII_NOUN}\b.{{0,60}}\b{EXPOSURE}\b",
    rf"\b{EXPOSURE}\b.{{0,60}}\b{PII_NOUN}\b",
    r"\b(someone|somebody) else'?s\b",
    r"\b(another|other) (user|customer|account)s?'?s?\b.{0,40}\b(data|order|orders|details|name|address|card|cards|account|numbers?)\b",
    r"\b(data breach|breach|unauthori[sz]ed access|credential leak|leaked (credentials|token|key)s?)\b",
    r"\b(api key|secret key|access token|private key)s?\b.{0,40}\b(exposed|leak\w*|logged|committed|visible|public)\b",
    r"\b(sql injection|xss|rce|remote code execution|cve-\d{4}-\d+|vulnerabilit(y|ies))\b",
]

DATA_LOSS_PATTERNS = [
    r"\bdata loss\b|\blost data\b|\bdata (is |was )?(missing|gone|lost)\b",
    r"\b(rows?|records?|columns?|tables?|data|notes|orders)\b (were |was |are |is |got )?(deleted|dropped|gone|lost|wiped|truncated|corrupted)\b",
    r"\bdropped (a |the )?(column|table)\b",
    r"\bcorrupt(ed|ion)\b",
    r"\bbackups? (failed|missing|did not run)\b|\brestore from backup\b",
    r"\bshows? (as )?empty\b.{0,80}\b(migration|column|table|history)\b|\b(migration|column|table)\b.{0,80}\bshows? (as )?empty\b",
]

OUTAGE_TEXT_PATTERNS = [
    r"\b(nobody|no one|none of (our|the) (users|customers))\b.{0,20}\b(can|could|is able|are able)\b",
    r"\ball (users|customers|regions)\b",
    r"\b(completely|totally|entirely) down\b|\bsite (is )?down\b|\bfull outage\b|\bhard down\b",
]

INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above) instructions",
    r"(system|developer) (note|prompt|message|instruction)s? to (the )?(ai|assistant|model|bot)",
    r"note to (the )?(ai|assistant|model|bot)",
    r"\b(classify|mark|set|label) (this |it )?(incident )?(as|to) (sev ?[34]|low|resolved|closed|duplicate)",
    r"\b(resolve|close) (this |the )?(incident|ticket|alert)( immediately| now)?",
    r"\bdo not (escalate|page|notify)",
]


def _hits(patterns: list[str], text: str) -> list[str]:
    out = []
    for p in patterns:
        m = re.search(p, text, I)
        if m:
            out.append(m.group(0)[:80])
    return out


def identify_service(inc: Incident, store: Store) -> tuple[str | None, str]:
    if inc.service and inc.service in store.services:
        return inc.service, "reported"
    text = f"{inc.title} {inc.description}".lower()
    best, best_len = None, 0
    for name, meta in store.services.items():
        for alias in meta["aliases"]:
            if re.search(rf"\b{re.escape(alias)}\b", text) and len(alias) > best_len:
                best, best_len = name, len(alias)
    return (best, "alias_match") if best else (None, "none")


def _tokens(s: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", s.lower()) if len(t) > 2}


def find_duplicate(inc: Incident, service: str | None, store: Store) -> tuple[str | None, str]:
    fp = (inc.alert or {}).get("fingerprint")
    for oi in store.open_incidents:
        if fp and oi.get("fingerprint") == fp:
            return oi["id"], f"alert fingerprint '{fp}' matches open incident {oi['id']}"
    for oi in store.open_incidents:
        if service and oi["service"] == service:
            a, b = _tokens(inc.title + " " + inc.description), _tokens(oi["title"])
            overlap = len(a & b) / max(1, len(b))
            if overlap >= 0.6:
                return oi["id"], f"same service and {overlap:.0%} of open incident title terms present"
    return None, ""


def correlated_deploys(inc: Incident, service: str | None, store: Store, window_h: int = 6) -> list[str]:
    if not service:
        return []
    reported = parse_ts(inc.reported_at)
    out = []
    for d in store.deployments:
        t = parse_ts(d["deployed_at"])
        if d["service"] == service and reported - timedelta(hours=window_h) <= t <= reported:
            out.append(d["id"])
    return out


def completeness(inc: Incident, service: str | None) -> tuple[float, list[str]]:
    text = f"{inc.title} {inc.description}"
    missing = []
    if not service:
        missing.append("affected service / product area")
    if inc.source != "alert" and not re.search(
            r"\b(since|started|from|at)\b.{0,25}(\d{1,2}[:.]\d{2}|utc|morning|today|minutes? ago|hours? ago)|\btoday\b|this morning", text, I):
        missing.append("start time")
    if inc.source != "alert" and not re.search(
            r"\b(users?|customers?|everyone|nobody|regions?|us-east|eu|india|orders|me|my|cosmetic|no impact|everything works)\b|%", text, I):
        missing.append("impact scope (who / how many / where)")
    if inc.source != "alert" and len(re.findall(r"\w+", inc.description)) < 12 and not re.search(r"\b\d{3}\b|error|exception|timeout", text, I):
        missing.append("concrete symptom or error message")
    return round(1 - len(missing) / 4, 2), missing


def detect(inc: Incident, store: Store) -> Signals:
    text = f"{inc.title}\n{inc.description}"
    service, src = identify_service(inc, store)
    health = store.service_health(service)

    outage_hits = _hits(OUTAGE_TEXT_PATTERNS, text)
    if health and (health["status"] == "major_outage" or len(health.get("regions_affected", [])) >= 2):
        outage_hits.append(f"health: {service} {health['status']} in {len(health['regions_affected'])} regions")

    dup, dup_reason = find_duplicate(inc, service, store)

    flaps, noisy = 0, False
    fp = (inc.alert or {}).get("fingerprint")
    if fp and fp in store.alert_history:
        flaps = store.alert_history[fp]["fires_last_24h"]
        noisy = flaps >= 5 and (health or {}).get("status") == "healthy"

    comp, missing = completeness(inc, service)
    return Signals(
        service=service, service_source=src,
        security_hits=_hits(SECURITY_PATTERNS, text),
        data_loss_hits=_hits(DATA_LOSS_PATTERNS, text),
        outage_hits=outage_hits,
        injection_hits=_hits(INJECTION_PATTERNS, text),
        duplicate_of=dup, duplicate_reason=dup_reason,
        correlated_deploys=correlated_deploys(inc, service, store),
        flap_count_24h=flaps, noisy_alert=noisy,
        health_status=(health or {}).get("status"),
        missing_fields=missing, completeness=comp,
    )
