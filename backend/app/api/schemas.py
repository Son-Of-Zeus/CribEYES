"""Pydantic schemas for API request/response models."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class PipelineEvent(BaseModel):
    """Event emitted during pipeline execution for SSE streaming."""
    
    event_type: str = Field(..., description="Event type: start, progress, complete, error, pipeline_complete")
    stage: str | None = Field(None, description="Pipeline stage: ingestion, detection, correlation, classification, playbook")
    message: str = Field(..., description="Human-readable message")
    data: dict[str, Any] = Field(default_factory=dict, description="Additional event data")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Event timestamp")


class IngestResponse(BaseModel):
    """Response from ingestion stage."""
    
    batch_id: str = Field(..., description="Unique batch identifier")
    events_ingested: int = Field(..., description="Number of events ingested")
    sourcetypes: list[str] = Field(default_factory=list, description="List of sourcetypes ingested")


class IncidentOut(BaseModel):
    """Incident output model for API responses."""
    
    incident_id: str
    window_ids: list[str] | None = None
    entity_overlap: dict[str, Any] | None = None
    temporal_score: float = 0.0
    entity_score: float = 0.0
    kill_chain_score: float = 0.0
    composite_score: float = 0.0
    mitre_techniques: list[str] | None = None
    mitre_tactic: str | None = None
    kill_chain_phase: str | None = None
    severity: int = 0
    attack_mitigations: list[str] | None = None
    d3fend_coverage: dict[str, Any] | None = None
    created_at: datetime | None = None


class PlaybookOut(BaseModel):
    """Playbook output model for API responses."""
    
    playbook_id: str
    incident_id: str
    content: str | None = None
    revision: int = 1
    grounding_notes: str | None = None
    accepted: bool = False
    event_citations: list[str] | None = None
    created_at: datetime | None = None


class PipelineRunResponse(BaseModel):
    """Response from pipeline run trigger."""
    
    run_id: str = Field(..., description="Unique run identifier")
    status: str = Field(..., description="Pipeline status: started, running, completed, failed")
    message: str = Field(default="Pipeline started successfully")


class PipelineStatusResponse(BaseModel):
    """Current pipeline status response."""
    
    run_id: str | None = None
    status: str = Field(..., description="Pipeline status")
    current_stage: str | None = None
    progress: dict[str, Any] = Field(default_factory=dict)
    completed_at: datetime | None = None


class HealthCheckResponse(BaseModel):
    """Health check response."""
    
    status: str = "healthy"
    version: str = "0.1.0"
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    database: str = "connected"
    mitre_mcp: str = "connected"
