"""Append-only JSONL trace per run: one line per pipeline step, including prompt and raw LLM output."""
from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

TRACE_DIR = Path(__file__).resolve().parent.parent / "traces"


class Tracer:
    def __init__(self, incident_id: str, enabled: bool = True):
        self.run_id = f"{incident_id}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:4]}"
        self.path = TRACE_DIR / f"{self.run_id}.jsonl"
        self.enabled = enabled
        self._t0 = time.perf_counter()
        if enabled:
            TRACE_DIR.mkdir(exist_ok=True)

    def log(self, step: str, **data):
        if not self.enabled:
            return
        rec = {"run_id": self.run_id, "t_ms": round((time.perf_counter() - self._t0) * 1000),
               "at": datetime.now(timezone.utc).isoformat(), "step": step, **data}
        with open(self.path, "a") as f:
            f.write(json.dumps(rec, default=str) + "\n")
