"""Loads the fictional knowledge base: runbooks, prior incidents, health, deploys, open incidents."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def parse_ts(s: str | None) -> datetime | None:
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


@dataclass
class RunbookChunk:
    id: str          # e.g. RB-checkout#elevated-5xx-after-deploy
    runbook: str
    heading: str
    text: str


@dataclass
class Store:
    services: dict
    health: dict
    deployments: list
    open_incidents: list
    prior_incidents: list
    alert_history: dict
    runbook_chunks: list[RunbookChunk] = field(default_factory=list)

    @classmethod
    def load(cls, data_dir: Path = DATA_DIR) -> "Store":
        rd = lambda name: json.loads((data_dir / name).read_text())
        store = cls(
            services=rd("services.json"),
            health=rd("service_health.json"),
            deployments=rd("deployments.json"),
            open_incidents=rd("open_incidents.json"),
            prior_incidents=rd("prior_incidents.json"),
            alert_history=rd("alert_history.json"),
        )
        for md in sorted((data_dir / "runbooks").glob("*.md")):
            stem = md.stem
            for section in re.split(r"^## ", md.read_text(), flags=re.M)[1:]:
                heading, _, body = section.partition("\n")
                store.runbook_chunks.append(RunbookChunk(
                    id=f"RB-{stem}#{_slug(heading)}", runbook=stem, heading=heading.strip(), text=body.strip()))
        return store

    def service_health(self, service: str | None) -> dict | None:
        return self.health["services"].get(service) if service else None
