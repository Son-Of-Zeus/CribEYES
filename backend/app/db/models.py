"""
SQLAlchemy 2.x ORM models for CRIBEyes pipeline stages.

- Event        : Stage 1 output (ingested + ECS-normalized log events)
- AnomalyWindow: Stage 2 output (feature-extracted time windows with anomaly scores)
- Incident     : Stage 3 output (correlated anomaly clusters with MITRE classification)
- Playbook     : Stage 4 output (LLM-generated response playbooks)
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _new_uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


# ---------------------------------------------------------------------------
# Stage 1: Ingested + normalized events
# ---------------------------------------------------------------------------

class Event(Base):
    """One ECS-normalized log event stored after Stage 1 ingestion."""

    __tablename__ = "events"

    # Primary key
    event_id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_new_uuid)

    # ECS core fields
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    event_kind: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_action: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_severity: Mapped[int] = mapped_column(Integer, default=0)

    # Network / host fields
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Identity / host fields (indexed for entity lookups in Stage 3)
    user_name: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    host_name: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    host_os_name: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Process / network metric fields
    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    network_bytes: Mapped[int] = mapped_column(Integer, default=0)

    # Threat enrichment (optional)
    threat_indicator_type: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Raw log line (always preserved)
    raw: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Ingestion metadata
    sourcetype: Mapped[str | None] = mapped_column(String(128), nullable=True)
    ingestion_batch_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    # Arbitrary key-value metadata (free-form labels)
    labels: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)



    def __repr__(self) -> str:
        return (
            f"<Event id={self.event_id!r} ts={self.timestamp!r} "
            f"action={self.event_action!r}>"
        )


# ---------------------------------------------------------------------------
# Stage 2: Feature-extracted time windows + anomaly detection results
# ---------------------------------------------------------------------------

class AnomalyWindow(Base):
    """
    One time window (e.g. 5-minute bucket) after feature extraction and
    anomaly scoring by PyOD.
    """

    __tablename__ = "anomaly_windows"

    window_id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_new_uuid)

    window_start: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    window_end: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    event_count: Mapped[int] = mapped_column(Integer, default=0)

    # PyOD raw anomaly score and derived fidelity score (both in [0, 1])
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0)
    fidelity_score: Mapped[float] = mapped_column(Float, default=0.0)

    # True if this window passes the fidelity threshold (i.e. is a real anomaly)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    # Entities observed in this window — used for correlation in Stage 3
    # {"users": [...], "ips": [...], "hosts": [...]}
    entities: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # tsfresh feature vector (full dict, can be large)
    features: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # Sourcetypes seen in this window
    sourcetypes: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    def __repr__(self) -> str:
        return (
            f"<AnomalyWindow id={self.window_id!r} "
            f"start={self.window_start!r} anomaly={self.is_anomaly!r} "
            f"fidelity={self.fidelity_score:.3f}>"
        )


# ---------------------------------------------------------------------------
# Stage 3: Correlated incident clusters + MITRE ATT&CK classification
# ---------------------------------------------------------------------------

class Incident(Base):
    """
    An attack incident formed by clustering correlated anomaly windows
    and classified against MITRE ATT&CK.
    """

    __tablename__ = "incidents"

    incident_id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_new_uuid)

    # IDs of AnomalyWindow records that form this incident
    window_ids: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # Entity overlap used during clustering (shared users/ips/hosts)
    entity_overlap: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # Correlation scores (each in [0, 1])
    temporal_score: Mapped[float] = mapped_column(Float, default=0.0)
    entity_score: Mapped[float] = mapped_column(Float, default=0.0)
    kill_chain_score: Mapped[float] = mapped_column(Float, default=0.0)
    composite_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)

    # MITRE ATT&CK classification
    mitre_techniques: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(128), nullable=True)
    kill_chain_phase: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Severity (0-100 normalized)
    severity: Mapped[int] = mapped_column(Integer, default=0, index=True)

    # ATT&CK Mitigations (e.g. ["M1036 Account Use Policies", ...])
    attack_mitigations: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # D3FEND coverage map produced in Stage 3 classification step
    # Structure documented in Plan.md §Phase 4 Step 4
    d3fend_coverage: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    # Timestamp when this incident record was created
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, nullable=False
    )

    def __repr__(self) -> str:
        return (
            f"<Incident id={self.incident_id!r} "
            f"severity={self.severity!r} score={self.composite_score:.3f} "
            f"techniques={self.mitre_techniques!r}>"
        )


# ---------------------------------------------------------------------------
# Stage 4: LLM-generated response playbooks
# ---------------------------------------------------------------------------

class Playbook(Base):
    """
    A response playbook produced by the LangGraph dual-agent system for
    a specific incident.  Multiple revisions may exist; only the latest
    accepted revision is presented to the analyst.
    """

    __tablename__ = "playbooks"

    playbook_id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_new_uuid)

    # Foreign key (logical, not enforced in SQLite) to Incident
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    # Playbook content as Markdown
    content: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Revision counter (starts at 1, incremented on each critic rejection)
    revision: Mapped[int] = mapped_column(Integer, default=1)

    # Grounding Critic notes for this revision
    grounding_notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Whether the Grounding Critic accepted this revision
    accepted: Mapped[bool] = mapped_column(Boolean, default=False)

    # Event IDs cited as evidence in the playbook
    event_citations: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # Timestamp
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, nullable=False
    )

    def __repr__(self) -> str:
        return (
            f"<Playbook id={self.playbook_id!r} "
            f"incident={self.incident_id!r} "
            f"revision={self.revision!r} accepted={self.accepted!r}>"
        )
