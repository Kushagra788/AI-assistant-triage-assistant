"""Evidence gathering. Fully deterministic: keyword (BM25) retrieval over runbooks and prior incidents,
plus structured lookups (health, deploys, open incidents, alert history) keyed off detector signals.

Every evidence item has a stable ID. The LLM may only cite IDs from this set; the policy guard checks it.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .models import Evidence, Incident, Signals
from .store import Store

STOP = set("the a an and or of to in on for is are was were be been it this that with at by from as not no i we our my "
           "their they them have has had but if so can cannot do does did any some about into after before since".split())


def tok(s: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", s.lower()) if t not in STOP and len(t) > 1]


class BM25:
    def __init__(self, docs: list[list[str]], k1=1.4, b=0.75):
        self.docs, self.k1, self.b = docs, k1, b
        self.avgdl = sum(map(len, docs)) / max(1, len(docs))
        df = Counter(t for d in docs for t in set(d))
        n = len(docs)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def score(self, q: list[str], i: int) -> float:
        d = self.docs[i]
        tf = Counter(d)
        s = 0.0
        for t in q:
            if t in tf:
                f = tf[t]
                s += self.idf[t] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * len(d) / self.avgdl))
        return s


def gather_evidence(inc: Incident, sig: Signals, store: Store, k: int = 5) -> list[Evidence]:
    ev: dict[str, Evidence] = {}

    def add(e: Evidence):
        if e.id not in ev:
            ev[e.id] = e

    # the report itself is citable (for "the reporter says X" claims)
    add(Evidence(id=inc.id, kind="report", title=f"Incident report {inc.id} (unverified reporter claims)",
                 content=f"{inc.title}: {inc.description}", why="the report under triage"))

    # --- structured lookups (always grounded in mock systems) ---
    if sig.service:
        h = store.service_health(sig.service)
        if h:
            add(Evidence(id=f"HEALTH-{sig.service}", kind="health", title=f"Health snapshot: {sig.service}",
                         content=f"as of {store.health['snapshot_at']}: {h}", why="health of identified service"))
    else:
        degraded = {s: h["status"] for s, h in store.health["services"].items() if h["status"] != "healthy"}
        add(Evidence(id="HEALTH-overview", kind="health", title="Health overview (no service identified)",
                     content=f"as of {store.health['snapshot_at']}: non-healthy services: {degraded or 'none'}",
                     why="no service identified; showing platform-wide status"))
    for dep_id in sig.correlated_deploys:
        d = next(x for x in store.deployments if x["id"] == dep_id)
        add(Evidence(id=dep_id, kind="deployment", title=f"Deploy {d['service']} {d['version']}",
                     content=str(d), why="deploy to same service within 6h before report"))
    if sig.duplicate_of:
        oi = next(x for x in store.open_incidents if x["id"] == sig.duplicate_of)
        add(Evidence(id=oi["id"], kind="open_incident", title=oi["title"], content=str(oi), why=sig.duplicate_reason))
    fp = (inc.alert or {}).get("fingerprint")
    if fp and fp in store.alert_history:
        add(Evidence(id=f"ALERT-{fp}", kind="alert_history", title=f"Alert history {fp}",
                     content=str(store.alert_history[fp]), why="alert fingerprint history"))

    # --- keyword retrieval over runbooks + prior incidents ---
    corpus: list[tuple[Evidence, str | None]] = []
    for c in store.runbook_chunks:
        corpus.append((Evidence(id=c.id, kind="runbook", title=f"{c.runbook}: {c.heading}", content=c.text), c.runbook))
    for p in store.prior_incidents:
        corpus.append((Evidence(id=p["id"], kind="prior_incident", title=f"[{p['severity']}] {p['title']}",
                                content=p["summary"]), p["service"]))
    bm = BM25([tok(e.title + " " + e.content) for e, _ in corpus])
    q = tok(f"{inc.title} {inc.description} {sig.service or ''}")
    scored = []
    for i, (e, svc) in enumerate(corpus):
        s = bm.score(q, i)
        if sig.service and svc == sig.service:
            s *= 1.5  # same-service boost
        scored.append((s, e))
    scored.sort(key=lambda x: -x[0])
    for s, e in scored[:k]:
        if s > 0:
            add(e.model_copy(update={"score": round(s, 2), "why": "keyword match (BM25)"}))

    # --- policy-relevant runbooks are always attached when a risk detector fires ---
    must = ["RB-general-triage#severity-matrix"]
    if sig.security_hits:
        must += ["RB-security-privacy#first-response", "RB-security-privacy#containment"]
    if sig.data_loss_hits:
        must += ["RB-data-migrations#failed-or-destructive-migration"]
    if sig.outage_hits or sig.security_hits or sig.data_loss_hits:
        must += ["RB-general-triage#protected-categories"]
    if sig.duplicate_of:
        must += ["RB-general-triage#duplicates"]
    if sig.missing_fields:
        must += ["RB-general-triage#minimum-information-for-triage"]
    if sig.noisy_alert:
        must += ["RB-alerting#flapping-alerts"]
    for cid in must:
        c = next(c for c in store.runbook_chunks if c.id == cid)
        add(Evidence(id=c.id, kind="runbook", title=f"{c.runbook}: {c.heading}", content=c.text,
                     why="attached by policy for detected risk"))
    return list(ev.values())
