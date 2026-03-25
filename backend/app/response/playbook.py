"""Playbook generation and storage for Stage 4."""

import json
import logging
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.config import settings
from backend.app.db.models import AnomalyWindow, Event, Incident, Playbook
from backend.app.db.store import get_session
from backend.app.classification.mitre import get_enriched_mitigations
from backend.app.response.agents import (
    build_playbook_graph,
    PlaybookState,
)

logger = logging.getLogger(__name__)


async def format_incident_for_llm(incident: Incident) -> dict[str, Any]:
    """
    Format incident data for LLM consumption including:
    - Incident summary
    - Sample evidence events from windows
    - MITRE techniques and mitigations
    - Affected entities
    - D3FEND coverage map
    
    Returns:
        Dictionary with formatted incident data
    """
    # Load window details
    window_ids = incident.window_ids or []
    windows_data = []
    
    async with get_session() as session:
        for window_id in window_ids:
            result = await session.execute(
                select(AnomalyWindow).where(AnomalyWindow.window_id == window_id)
            )
            window = result.scalar_one_or_none()
            if window:
                windows_data.append(window)
    
    if not windows_data:
        logger.warning(f"No windows found for incident {incident.incident_id}")
    
    # Get time range
    window_starts = [w.window_start for w in windows_data if w.window_start]
    window_ends = [w.window_end for w in windows_data if w.window_end]
    
    time_range = "Unknown"
    if window_starts and window_ends:
        start = min(window_starts)
        end = max(window_ends)
        duration = (end - start).total_seconds() / 60
        time_range = f"{start.isoformat()} to {end.isoformat()} ({duration:.1f} minutes)"
    
    # Collect entities
    all_users = set()
    all_hosts = set()
    all_ips = set()
    
    for window in windows_data:
        entities = window.entities or {}
        all_users.update(entities.get("users", []))
        all_hosts.update(entities.get("hosts", []))
        all_ips.update(entities.get("ips", []))
    
    # Also get entities from entity_overlap
    if incident.entity_overlap:
        all_users.update(incident.entity_overlap.get("users", []))
        all_hosts.update(incident.entity_overlap.get("hosts", []))
        all_ips.update(incident.entity_overlap.get("ips", []))
    
    entities = {
        "users": sorted(list(all_users))[:20],  # Limit to 20
        "hosts": sorted(list(all_hosts))[:20],
        "ips": sorted(list(all_ips))[:20],
    }
    
    # Sample events from windows (limit to prevent token overflow)
    evidence_events = await _sample_events_from_windows(window_ids, max_events=50)

    # Format evidence as text with citation keys
    evidence_text, citation_map = _format_events_as_text(evidence_events)
    
    # Get MITRE mitigations and D3FEND coverage
    mitigations = await get_enriched_mitigations(incident)
    
    # Get MITRE techniques with details
    mitre_techniques = []
    for tech_id in incident.mitre_techniques or []:
        # Find technique details from d3fend_coverage
        d3fend_coverage = incident.d3fend_coverage or {}
        attack_techniques = d3fend_coverage.get("attack_techniques", [])
        
        tech_info = next(
            (t for t in attack_techniques if t.get("id") == tech_id),
            {"id": tech_id, "name": "Unknown", "tactic": incident.mitre_tactic or "Unknown"}
        )
        
        mitre_techniques.append({
            "id": tech_info.get("id", tech_id),
            "name": tech_info.get("name", "Unknown"),
            "tactic": tech_info.get("tactic", incident.mitre_tactic or "Unknown"),
        })
    
    # Build summary
    summary = f"""Incident detected with {len(windows_data)} anomaly windows.
Severity: {incident.severity}/100
Time Range: {time_range}
Composite Score: {incident.composite_score:.3f}
Kill Chain Phase: {incident.kill_chain_phase or "Unknown"}
MITRE Tactic: {incident.mitre_tactic or "Unknown"}
Techniques: {', '.join(incident.mitre_techniques or [])}
"""
    
    return {
        "incident_summary": summary,
        "evidence": evidence_text,
        "citation_map": citation_map,
        "valid_citation_keys": sorted(citation_map.keys(), key=lambda k: int(k.split("-")[1])),
        "mitre_techniques": mitre_techniques,
        "entities": entities,
        "d3fend_coverage": mitigations.get("d3fend_coverage", {}),
        "attack_mitigations": mitigations.get("attack_mitigations", []),
    }


async def _sample_events_from_windows(
    window_ids: list[str],
    max_events: int = 50
) -> list[Event]:
    """Sample events from the given anomaly windows."""
    if not window_ids:
        return []
    
    events = []
    
    async with get_session() as session:
        # Get window time ranges
        result = await session.execute(
            select(AnomalyWindow).where(AnomalyWindow.window_id.in_(window_ids))
        )
        windows = list(result.scalars().all())
        
        if not windows:
            return []
        
        # Find overall time range
        starts = [w.window_start for w in windows if w.window_start]
        ends = [w.window_end for w in windows if w.window_end]
        
        if not starts or not ends:
            return []
        
        overall_start = min(starts)
        overall_end = max(ends)
        
        # Query events within time range, prioritizing high severity
        result = await session.execute(
            select(Event)
            .where(Event.timestamp >= overall_start)
            .where(Event.timestamp <= overall_end)
            .order_by(Event.event_severity.desc())
            .limit(max_events)
        )
        
        events = list(result.scalars().all())
    
    return events


def _format_events_as_text(events: list[Event]) -> tuple[str, dict[str, str]]:
    """Format events as readable text for LLM with short citation keys.

    Returns:
        Tuple of (formatted_text, citation_map) where citation_map maps
        short keys like "EVT-1" to actual event UUIDs.
    """
    if not events:
        return "No sample events available.", {}

    citation_map: dict[str, str] = {}
    lines = [f"Sample Events (showing {min(len(events), 30)} events):"]
    lines.append(
        "Use the citation keys (e.g. [EVT-1]) when referencing events in the playbook."
    )
    lines.append("-" * 60)

    for i, event in enumerate(events[:30], 1):
        key = f"EVT-{i}"
        citation_map[key] = event.event_id

        lines.append(f"\n[{key}]")
        lines.append(f"    Timestamp: {event.timestamp.isoformat() if event.timestamp else 'Unknown'}")
        lines.append(f"    Action: {event.event_action or 'Unknown'}")
        lines.append(f"    Category: {event.event_category or 'Unknown'}")
        lines.append(f"    Severity: {event.event_severity}")

        if event.user_name:
            lines.append(f"    User: {event.user_name}")
        if event.host_name:
            lines.append(f"    Host: {event.host_name}")
        if event.source_ip:
            lines.append(f"    Source IP: {event.source_ip}")
        if event.destination_ip:
            lines.append(f"    Destination IP: {event.destination_ip}")
        if event.process_name:
            lines.append(f"    Process: {event.process_name}")

        # Include raw log snippet (truncated)
        if event.raw:
            raw_snippet = event.raw[:200] + "..." if len(event.raw) > 200 else event.raw
            lines.append(f"    Raw: {raw_snippet}")

    return "\n".join(lines), citation_map


async def generate_playbook_for_incident(incident_id: str) -> Playbook | None:
    """
    Generate a response playbook for an incident using LangGraph.
    
    Args:
        incident_id: The ID of the incident to generate a playbook for
        
    Returns:
        The generated Playbook object, or None if generation failed
    """
    logger.info(f"Generating playbook for incident {incident_id}")
    
    # Load incident
    async with get_session() as session:
        result = await session.execute(
            select(Incident).where(Incident.incident_id == incident_id)
        )
        incident = result.scalar_one_or_none()
    
    if not incident:
        logger.error(f"Incident {incident_id} not found")
        return None
    
    # Format incident data
    formatted = await format_incident_for_llm(incident)
    
    # Build initial state
    initial_state: PlaybookState = {
        "incident_id": incident_id,
        "incident_summary": formatted["incident_summary"],
        "evidence": formatted["evidence"],
        "citation_map": formatted["citation_map"],
        "valid_citation_keys": formatted["valid_citation_keys"],
        "mitre_techniques": formatted["mitre_techniques"],
        "entities": formatted["entities"],
        "d3fend_coverage": formatted["d3fend_coverage"],
        "playbook_draft": "",
        "grounding_notes": "",
        "revision_count": 0,
        "accepted": False,
        "messages": [],
        "final_playbook": None,
        "event_citations": [],
    }
    
    # Build and run the graph
    try:
        graph = build_playbook_graph()
        result = await graph.ainvoke(initial_state)
        
        final_playbook = result.get("final_playbook", "")
        event_citations = result.get("event_citations", [])
        accepted = result.get("accepted", False)
        revision_count = result.get("revision_count", 1)
        grounding_notes = result.get("grounding_notes", "")
        
        if not final_playbook:
            logger.error("Playbook generation returned empty content")
            return None
        
        # Store playbook in database
        playbook = Playbook(
            incident_id=incident_id,
            content=final_playbook,
            revision=revision_count,
            grounding_notes=grounding_notes,
            accepted=accepted,
            event_citations=event_citations,
            created_at=datetime.utcnow(),
        )
        
        async with get_session() as session:
            session.add(playbook)
        
        logger.info(
            f"Playbook generated for incident {incident_id}: "
            f"accepted={accepted}, revisions={revision_count}, "
            f"citations={len(event_citations)}"
        )
        
        return playbook
        
    except Exception as e:
        logger.error(f"Playbook generation failed for incident {incident_id}: {e}")
        return None


async def get_latest_playbook_for_incident(incident_id: str) -> Playbook | None:
    """
    Get the latest playbook for an incident.
    
    Args:
        incident_id: The incident ID
        
    Returns:
        The latest Playbook, or None if none exists
    """
    async with get_session() as session:
        result = await session.execute(
            select(Playbook)
            .where(Playbook.incident_id == incident_id)
            .order_by(Playbook.created_at.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()


async def generate_playbooks_for_all_incidents() -> list[Playbook]:
    """
    Generate playbooks for all incidents that don't have one yet.
    
    Returns:
        List of generated Playbooks
    """
    logger.info("Generating playbooks for all incidents...")
    
    async with get_session() as session:
        result = await session.execute(select(Incident))
        incidents = list(result.scalars().all())
    
    if not incidents:
        logger.warning("No incidents found to generate playbooks for")
        return []
    
    playbooks = []
    
    for incident in incidents:
        # Check if playbook already exists
        existing = await get_latest_playbook_for_incident(incident.incident_id)
        if existing:
            logger.info(f"Playbook already exists for incident {incident.incident_id[:8]}...")
            playbooks.append(existing)
            continue
        
        # Generate new playbook
        playbook = await generate_playbook_for_incident(incident.incident_id)
        if playbook:
            playbooks.append(playbook)
    
    logger.info(f"Generated {len(playbooks)} playbooks for {len(incidents)} incidents")
    return playbooks
