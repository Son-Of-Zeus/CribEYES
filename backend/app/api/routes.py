"""FastAPI routes for CRIBEyes API with SSE streaming."""

import asyncio
import json
import logging
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

from fastapi import APIRouter, HTTPException
from sse_starlette.sse import EventSourceResponse

from backend.app.api.schemas import (
    HealthCheckResponse,
    IncidentOut,
    PipelineEvent,
    PipelineRunResponse,
    PipelineStatusResponse,
    PlaybookOut,
)
from backend.app.config import settings
from backend.app.db.store import get_session, reset_all_tables
from backend.app.db.models import Incident, Playbook
from backend.app.ingest.normalizer import ingest_directory
from backend.app.detection.features import run_feature_extraction
from backend.app.detection.anomaly import detect_and_store_anomalies
from backend.app.correlation.cluster import correlate_anomalies
from backend.app.classification.mitre import classify_all_incidents
from backend.app.response.playbook import generate_playbooks_for_all_incidents

logger = logging.getLogger(__name__)
router = APIRouter()

# Global state for pipeline runs
_pipeline_queues: dict[str, asyncio.Queue] = {}
_pipeline_status: dict[str, dict[str, Any]] = {}


@router.get("/health", response_model=HealthCheckResponse)
async def health_check() -> HealthCheckResponse:
    """Health check endpoint."""
    # Check database connection
    try:
        async with get_session() as session:
            # Just test the connection
            pass
        db_status = "connected"
    except Exception as e:
        logger.warning(f"Database health check failed: {e}")
        db_status = "disconnected"
    
    # Check mitre-mcp connection (optional)
    # mitre-mcp uses FastMCP streamable HTTP — no /health endpoint.
    # Any HTTP response from the MCP endpoint means the server is alive.
    try:
        import httpx
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(settings.mitre_mcp_url)
            mitre_status = "connected"
    except Exception:
        mitre_status = "unavailable"
    
    return HealthCheckResponse(
        status="healthy",
        database=db_status,
        mitre_mcp=mitre_status,
    )


@router.post("/pipeline/run", response_model=PipelineRunResponse)
async def trigger_pipeline() -> PipelineRunResponse:
    """Trigger the full CRIBEyes pipeline."""
    run_id = str(uuid.uuid4())
    
    # Create queue for this run
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    _pipeline_queues[run_id] = queue
    _pipeline_status[run_id] = {
        "status": "running",
        "current_stage": None,
        "progress": {},
    }
    
    # Start pipeline in background task
    asyncio.create_task(_run_pipeline_task(run_id, queue))
    
    logger.info(f"Pipeline triggered with run_id: {run_id}")
    
    return PipelineRunResponse(
        run_id=run_id,
        status="started",
        message="Pipeline started successfully. Connect to /pipeline/{run_id}/stream for events.",
    )


@router.get("/pipeline/{run_id}/stream")
async def stream_pipeline_events(run_id: str) -> EventSourceResponse:
    """SSE endpoint for pipeline events."""
    if run_id not in _pipeline_queues:
        raise HTTPException(status_code=404, detail=f"Pipeline run {run_id} not found")
    
    queue = _pipeline_queues[run_id]
    
    async def event_generator() -> AsyncGenerator[dict[str, Any], None]:
        """Generate SSE events from queue."""
        try:
            while True:
                # Wait for event with timeout for keepalive
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                except asyncio.TimeoutError:
                    # Send keepalive ping
                    yield {
                        "event": "message",
                        "data": json.dumps({"event_type": "ping", "message": "keepalive"}),
                    }
                    continue
                
                if event.get("event_type") == "pipeline_complete":
                    # Final event, send and exit
                    yield {
                        "event": "message",
                        "data": json.dumps(event),
                    }
                    break
                elif event.get("event_type") == "error":
                    # Error event
                    yield {
                        "event": "message",
                        "data": json.dumps(event),
                    }
                    break
                else:
                    # Regular event - send as "message" for default EventSource handler
                    yield {
                        "event": "message",
                        "data": json.dumps(event),
                    }
        except Exception as e:
            logger.error(f"Error in event generator: {e}")
            yield {
                "event": "message",
                "data": json.dumps({"event_type": "error", "message": str(e)}),
            }
        finally:
            # Cleanup
            if run_id in _pipeline_queues:
                del _pipeline_queues[run_id]
    
    return EventSourceResponse(event_generator())


async def _emit_event(
    queue: asyncio.Queue[dict[str, Any]],
    event_type: str,
    stage: str | None,
    message: str,
    data: dict[str, Any] | None = None,
) -> None:
    """Emit an event to the queue."""
    event = {
        "event_type": event_type,
        "stage": stage,
        "message": message,
        "data": data or {},
    }
    await queue.put(event)


async def _run_pipeline_task(run_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
    """Run the full pipeline and emit events."""
    batch_id = str(uuid.uuid4())
    
    try:
        # Clean slate for each pipeline run (PoC)
        await reset_all_tables()

        # Stage 1: Ingestion
        await _emit_event(queue, "start", "ingestion", "Starting Stage 1: Ingestion & Normalization")
        _pipeline_status[run_id]["current_stage"] = "ingestion"
        
        try:
            events_ingested = await ingest_directory(settings.data_dir, batch_id)
            await _emit_event(
                queue,
                "progress",
                "ingestion",
                f"Ingested {events_ingested} events",
                {"events_ingested": events_ingested, "batch_id": batch_id},
            )
        except Exception as e:
            logger.error(f"Ingestion failed: {e}")
            await _emit_event(queue, "error", "ingestion", f"Ingestion failed: {e}")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        if events_ingested == 0:
            await _emit_event(queue, "error", "ingestion", "No events ingested. Check data directory.")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        await _emit_event(queue, "complete", "ingestion", "Stage 1 complete: Events ingested successfully")
        
        # Stage 2: Feature Extraction + Anomaly Detection
        await _emit_event(queue, "start", "detection", "Starting Stage 2: Feature Extraction & Anomaly Detection")
        _pipeline_status[run_id]["current_stage"] = "detection"
        
        try:
            feature_matrix, window_metadata = await run_feature_extraction(settings.window_minutes)
            await _emit_event(
                queue,
                "progress",
                "detection",
                f"Extracted features for {len(feature_matrix)} windows",
                {"windows": len(feature_matrix), "features": feature_matrix.shape[1] if not feature_matrix.empty else 0},
            )
            
            high_confidence_ids = await detect_and_store_anomalies(feature_matrix, window_metadata)
            await _emit_event(
                queue,
                "progress",
                "detection",
                f"Detected {len(high_confidence_ids)} high-confidence anomalies",
                {"anomalies_detected": len(high_confidence_ids)},
            )
        except Exception as e:
            logger.error(f"Anomaly detection failed: {e}")
            await _emit_event(queue, "error", "detection", f"Anomaly detection failed: {e}")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        if not high_confidence_ids:
            await _emit_event(queue, "error", "detection", "No anomalies detected. Check fidelity threshold.")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        await _emit_event(queue, "complete", "detection", "Stage 2 complete: Anomalies detected")
        
        # Stage 3: Correlation + Classification
        await _emit_event(queue, "start", "correlation", "Starting Stage 3: Correlation & Classification")
        _pipeline_status[run_id]["current_stage"] = "correlation"
        
        try:
            incidents = await correlate_anomalies(min_composite_score=0.3)
            await _emit_event(
                queue,
                "progress",
                "correlation",
                f"Correlated anomalies into {len(incidents)} incidents",
                {"incidents_formed": len(incidents)},
            )
        except Exception as e:
            logger.error(f"Correlation failed: {e}")
            await _emit_event(queue, "error", "correlation", f"Correlation failed: {e}")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        if not incidents:
            await _emit_event(queue, "error", "correlation", "No incidents formed from anomalies.")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        await _emit_event(queue, "complete", "correlation", "Stage 3 complete: Incidents correlated")
        
        # Stage 3b: MITRE Classification
        await _emit_event(queue, "start", "classification", "Starting MITRE ATT&CK Classification")
        _pipeline_status[run_id]["current_stage"] = "classification"
        
        try:
            classified_incidents = await classify_all_incidents()
            await _emit_event(
                queue,
                "progress",
                "classification",
                f"Classified {len(classified_incidents)} incidents with MITRE ATT&CK",
                {"incidents_classified": len(classified_incidents)},
            )
        except Exception as e:
            logger.error(f"Classification failed: {e}")
            await _emit_event(queue, "error", "classification", f"Classification failed: {e}")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        await _emit_event(queue, "complete", "classification", "Stage 3b complete: Incidents classified")
        
        # Stage 4: Playbook Generation
        await _emit_event(queue, "start", "playbook", "Starting Stage 4: Response Playbook Generation")
        _pipeline_status[run_id]["current_stage"] = "playbook"
        
        try:
            playbooks = await generate_playbooks_for_all_incidents()
            await _emit_event(
                queue,
                "progress",
                "playbook",
                f"Generated {len(playbooks)} response playbooks",
                {"playbooks_generated": len(playbooks)},
            )
        except Exception as e:
            logger.error(f"Playbook generation failed: {e}")
            await _emit_event(queue, "error", "playbook", f"Playbook generation failed: {e}")
            _pipeline_status[run_id]["status"] = "failed"
            return
        
        await _emit_event(queue, "complete", "playbook", "Stage 4 complete: Playbooks generated")
        
        # Pipeline complete
        _pipeline_status[run_id]["status"] = "completed"
        _pipeline_status[run_id]["current_stage"] = None
        _pipeline_status[run_id]["completed_at"] = str(asyncio.get_event_loop().time())
        
        await _emit_event(
            queue,
            "pipeline_complete",
            None,
            "Pipeline execution complete",
            {
                "events_ingested": events_ingested,
                "anomalies_detected": len(high_confidence_ids),
                "incidents_formed": len(incidents),
                "playbooks_generated": len(playbooks),
            },
        )
        
    except Exception as e:
        logger.error(f"Pipeline execution failed: {e}")
        await _emit_event(queue, "error", None, f"Pipeline failed: {e}")
        _pipeline_status[run_id]["status"] = "failed"


@router.get("/pipeline/{run_id}/status", response_model=PipelineStatusResponse)
async def get_pipeline_status(run_id: str) -> PipelineStatusResponse:
    """Get the current status of a pipeline run."""
    if run_id not in _pipeline_status:
        raise HTTPException(status_code=404, detail=f"Pipeline run {run_id} not found")
    
    status = _pipeline_status[run_id]
    return PipelineStatusResponse(
        run_id=run_id,
        status=status.get("status", "unknown"),
        current_stage=status.get("current_stage"),
        progress=status.get("progress", {}),
    )


@router.get("/incidents", response_model=list[IncidentOut])
async def list_incidents() -> list[IncidentOut]:
    """List all incidents."""
    async with get_session() as session:
        from sqlalchemy import select
        result = await session.execute(select(Incident).order_by(Incident.created_at.desc()))
        incidents = result.scalars().all()
    
    return [
        IncidentOut(
            incident_id=inc.incident_id,
            window_ids=inc.window_ids,
            entity_overlap=inc.entity_overlap,
            temporal_score=inc.temporal_score,
            entity_score=inc.entity_score,
            kill_chain_score=inc.kill_chain_score,
            composite_score=inc.composite_score,
            mitre_techniques=inc.mitre_techniques,
            mitre_tactic=inc.mitre_tactic,
            kill_chain_phase=inc.kill_chain_phase,
            severity=inc.severity,
            attack_mitigations=inc.attack_mitigations,
            d3fend_coverage=inc.d3fend_coverage,
            created_at=inc.created_at,
        )
        for inc in incidents
    ]


@router.get("/incidents/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: str) -> IncidentOut:
    """Get a specific incident by ID."""
    async with get_session() as session:
        from sqlalchemy import select
        result = await session.execute(select(Incident).where(Incident.incident_id == incident_id))
        incident = result.scalar_one_or_none()
    
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    
    return IncidentOut(
        incident_id=incident.incident_id,
        window_ids=incident.window_ids,
        entity_overlap=incident.entity_overlap,
        temporal_score=incident.temporal_score,
        entity_score=incident.entity_score,
        kill_chain_score=incident.kill_chain_score,
        composite_score=incident.composite_score,
        mitre_techniques=incident.mitre_techniques,
        mitre_tactic=incident.mitre_tactic,
        kill_chain_phase=incident.kill_chain_phase,
        severity=incident.severity,
        attack_mitigations=incident.attack_mitigations,
        d3fend_coverage=incident.d3fend_coverage,
        created_at=incident.created_at,
    )


@router.get("/incidents/{incident_id}/playbook", response_model=PlaybookOut)
async def get_incident_playbook(incident_id: str) -> PlaybookOut:
    """Get the latest playbook for an incident."""
    async with get_session() as session:
        from sqlalchemy import select
        result = await session.execute(
            select(Playbook)
            .where(Playbook.incident_id == incident_id)
            .order_by(Playbook.created_at.desc())
            .limit(1)
        )
        playbook = result.scalar_one_or_none()
    
    if not playbook:
        raise HTTPException(status_code=404, detail=f"No playbook found for incident {incident_id}")
    
    return PlaybookOut(
        playbook_id=playbook.playbook_id,
        incident_id=playbook.incident_id,
        content=playbook.content,
        revision=playbook.revision,
        grounding_notes=playbook.grounding_notes,
        accepted=playbook.accepted,
        event_citations=playbook.event_citations,
        created_at=playbook.created_at,
    )


@router.get("/playbooks", response_model=list[PlaybookOut])
async def list_playbooks() -> list[PlaybookOut]:
    """List all playbooks."""
    async with get_session() as session:
        from sqlalchemy import select
        result = await session.execute(select(Playbook).order_by(Playbook.created_at.desc()))
        playbooks = result.scalars().all()
    
    return [
        PlaybookOut(
            playbook_id=pb.playbook_id,
            incident_id=pb.incident_id,
            content=pb.content,
            revision=pb.revision,
            grounding_notes=pb.grounding_notes,
            accepted=pb.accepted,
            event_citations=pb.event_citations,
            created_at=pb.created_at,
        )
        for pb in playbooks
    ]
