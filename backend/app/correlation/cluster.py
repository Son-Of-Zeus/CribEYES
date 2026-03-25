"""
Anomaly clustering module for Stage 3.

Correlates high-fidelity anomaly windows into incident clusters
using multi-dimensional scoring and Union-Find algorithm.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any

from sqlalchemy import select

from backend.app.db.models import AnomalyWindow, Incident
from backend.app.db.store import get_session, batch_insert_incidents
from backend.app.correlation.scorer import (
    composite_score,
    entity_overlap_score,
    infer_kill_chain_phase,
    kill_chain_coherence_score,
    temporal_proximity_score,
)

logger = logging.getLogger(__name__)


class UnionFind:
    """Union-Find (Disjoint Set Union) for clustering windows."""
    
    def __init__(self, items: list[str]):
        self.parent = {item: item for item in items}
        self.rank = {item: 0 for item in items}
    
    def find(self, x: str) -> str:
        """Find root of x with path compression."""
        if self.parent[x] != x:
            self.parent[x] = self.find(self.parent[x])
        return self.parent[x]
    
    def union(self, x: str, y: str) -> None:
        """Union sets containing x and y."""
        root_x = self.find(x)
        root_y = self.find(y)
        
        if root_x == root_y:
            return
        
        # Union by rank
        if self.rank[root_x] < self.rank[root_y]:
            root_x, root_y = root_y, root_x
        
        self.parent[root_y] = root_x
        
        if self.rank[root_x] == self.rank[root_y]:
            self.rank[root_x] += 1


def build_inverted_index(windows: list[AnomalyWindow]) -> dict[str, dict[str, set[str]]]:
    """
    Build inverted index for fast entity-based lookup.
    
    Returns:
        Dict mapping entity_type -> entity_value -> set of window_ids
    """
    index: dict[str, dict[str, set[str]]] = {
        "users": defaultdict(set),
        "ips": defaultdict(set),
        "hosts": defaultdict(set),
    }
    
    for window in windows:
        wid = window.window_id
        entities = window.entities or {}
        
        for user in entities.get("users", []):
            index["users"][user].add(wid)
        
        for ip in entities.get("ips", []):
            index["ips"][ip].add(wid)
        
        for host in entities.get("hosts", []):
            index["hosts"][host].add(wid)
    
    return index


def get_candidate_pairs(
    windows: list[AnomalyWindow],
    inverted_index: dict[str, dict[str, set[str]]],
) -> set[tuple[str, str]]:
    """
    Generate candidate window pairs that share at least one entity.
    
    This avoids O(n²) exhaustive search by only checking windows
    that share users, IPs, or hosts.
    
    Returns:
        Set of (window_id_a, window_id_b) tuples where a < b
    """
    candidates = set()
    window_ids = {w.window_id for w in windows}
    
    # For each entity type, generate pairs from windows sharing that entity
    for entity_type, entity_map in inverted_index.items():
        for entity_value, window_set in entity_map.items():
            window_list = sorted(window_set & window_ids)
            
            # Generate all pairs from this entity group
            for i in range(len(window_list)):
                for j in range(i + 1, len(window_list)):
                    pair = (window_list[i], window_list[j])
                    candidates.add(pair)
    
    return candidates


def get_window_map(windows: list[AnomalyWindow]) -> dict[str, AnomalyWindow]:
    """Create lookup dict from window_id to window."""
    return {w.window_id: w for w in windows}


def correlate_and_cluster(
    windows: list[AnomalyWindow],
    min_composite_score: float = 0.3,
) -> list[dict[str, Any]]:
    """
    Correlate anomaly windows into incident clusters.
    
    Algorithm:
        1. Build inverted index on entities
        2. Generate candidate pairs sharing entities
        3. Score each pair on temporal, entity, coherence dimensions
        4. Union-Find clustering for pairs above threshold
        5. Create incident records from clusters
    
    Args:
        windows: List of high-fidelity anomaly windows
        min_composite_score: Minimum composite score to form edge
        
    Returns:
        List of incident dicts ready for database insertion
    """
    if not windows:
        logger.warning("No windows to correlate")
        return []
    
    logger.info(f"Correlating {len(windows)} anomaly windows...")
    
    # Build lookup structures
    window_map = get_window_map(windows)
    inverted_index = build_inverted_index(windows)
    
    # Get candidate pairs (share at least one entity)
    candidate_pairs = get_candidate_pairs(windows, inverted_index)
    logger.info(f"Found {len(candidate_pairs)} candidate pairs to evaluate")
    
    # Initialize Union-Find
    window_ids = [w.window_id for w in windows]
    uf = UnionFind(window_ids)
    
    # Score pairs and union if above threshold
    edges_formed = 0
    pair_scores = []
    
    for wid_a, wid_b in candidate_pairs:
        window_a = window_map[wid_a]
        window_b = window_map[wid_b]
        
        # Calculate temporal score
        temporal = temporal_proximity_score(
            window_a.window_start,
            window_a.window_end,
            window_b.window_start,
            window_b.window_end,
        )
        
        # Calculate entity score
        entity = entity_overlap_score(
            window_a.entities or {},
            window_b.entities or {},
        )
        
        # Infer kill chain phases (categories stored in entities JSON)
        entities_a = window_a.entities or {}
        entities_b = window_b.entities or {}
        phase_a = infer_kill_chain_phase(
            window_a.sourcetypes,
            entities_a.get("event_categories"),
            entities_a.get("event_actions"),
        )
        phase_b = infer_kill_chain_phase(
            window_b.sourcetypes,
            entities_b.get("event_categories"),
            entities_b.get("event_actions"),
        )
        
        # Calculate coherence (single pair = 1.0 if ordered correctly)
        coherence = kill_chain_coherence_score([phase_a, phase_b])
        
        # Calculate composite score
        composite = composite_score(temporal, entity, coherence)
        
        pair_scores.append({
            "a": wid_a,
            "b": wid_b,
            "temporal": temporal,
            "entity": entity,
            "coherence": coherence,
            "composite": composite,
        })
        
        # Union if above threshold
        if composite >= min_composite_score:
            uf.union(wid_a, wid_b)
            edges_formed += 1
    
    logger.info(f"Formed {edges_formed} edges above threshold {min_composite_score}")
    
    # Build clusters from Union-Find
    clusters: dict[str, list[str]] = defaultdict(list)
    for wid in window_ids:
        root = uf.find(wid)
        clusters[root].append(wid)
    
    # Filter out single-window clusters (noise)
    multi_window_clusters = {
        root: members for root, members in clusters.items()
        if len(members) >= 2
    }
    
    # Also include isolated high-fidelity windows as single-window incidents
    single_windows = [
        wid for wid in window_ids
        if len(clusters[uf.find(wid)]) == 1
    ]
    
    logger.info(
        f"Formed {len(multi_window_clusters)} multi-window clusters, "
        f"{len(single_windows)} single-window incidents"
    )
    
    # Create incident records
    incidents = []
    
    # Multi-window clusters
    for root, window_ids_list in multi_window_clusters.items():
        incident = _create_incident_from_cluster(
            window_ids_list,
            window_map,
            pair_scores,
        )
        incidents.append(incident)
    
    # Single-window incidents
    for wid in single_windows:
        window = window_map[wid]
        incident = _create_single_window_incident(window)
        incidents.append(incident)
    
    logger.info(f"Created {len(incidents)} total incidents")
    
    return incidents


def _create_incident_from_cluster(
    window_ids_list: list[str],
    window_map: dict[str, AnomalyWindow],
    pair_scores: list[dict],
) -> dict[str, Any]:
    """Create incident dict from a cluster of windows."""
    windows = [window_map[wid] for wid in window_ids_list]
    
    # Calculate aggregate scores
    temporal_scores = []
    entity_scores = []
    coherence_scores = []
    
    # Get scores for pairs within this cluster
    cluster_pairs = [
        p for p in pair_scores
        if p["a"] in window_ids_list and p["b"] in window_ids_list
    ]
    
    for p in cluster_pairs:
        temporal_scores.append(p["temporal"])
        entity_scores.append(p["entity"])
        coherence_scores.append(p["coherence"])
    
    # Average scores
    temporal_score = sum(temporal_scores) / len(temporal_scores) if temporal_scores else 0.5
    entity_score = sum(entity_scores) / len(entity_scores) if entity_scores else 0.5
    
    # Calculate coherence across all windows in order
    phases = []
    for w in sorted(windows, key=lambda x: x.window_start or ""):
        ents = w.entities or {}
        phase = infer_kill_chain_phase(w.sourcetypes, ents.get("event_categories"), ents.get("event_actions"))
        if phase:
            phases.append(phase)
    
    kill_chain_score = kill_chain_coherence_score(phases)
    composite = composite_score(temporal_score, entity_score, kill_chain_score)
    
    # Calculate entity overlap
    all_users = set()
    all_ips = set()
    all_hosts = set()
    
    for w in windows:
        entities = w.entities or {}
        all_users.update(entities.get("users", []))
        all_ips.update(entities.get("ips", []))
        all_hosts.update(entities.get("hosts", []))
    
    # Infer kill chain phase for incident (most common)
    from collections import Counter
    phase_counts = Counter(phases)
    dominant_phase = phase_counts.most_common(1)[0][0] if phase_counts else None
    
    # Calculate severity (0-100)
    max_fidelity = max(w.fidelity_score for w in windows)
    event_count = sum(w.event_count for w in windows)
    severity = min(int(max_fidelity * 50 + min(event_count / 10, 50)), 100)
    
    return {
        "window_ids": window_ids_list,
        "entity_overlap": {
            "users": list(all_users),
            "ips": list(all_ips),
            "hosts": list(all_hosts),
        },
        "temporal_score": temporal_score,
        "entity_score": entity_score,
        "kill_chain_score": kill_chain_score,
        "composite_score": composite,
        "kill_chain_phase": dominant_phase,
        "severity": severity,
        "mitre_techniques": [],  # To be filled by classification
        "mitre_tactic": None,
        "attack_mitigations": [],
        "d3fend_coverage": {},
    }


def _create_single_window_incident(window: AnomalyWindow) -> dict[str, Any]:
    """Create incident dict from a single window."""
    entities = window.entities or {}
    
    phase = infer_kill_chain_phase(window.sourcetypes, entities.get("event_categories"), entities.get("event_actions"))
    
    severity = min(int(window.fidelity_score * 70 + min(window.event_count / 5, 30)), 100)
    
    return {
        "window_ids": [window.window_id],
        "entity_overlap": {
            "users": entities.get("users", []),
            "ips": entities.get("ips", []),
            "hosts": entities.get("hosts", []),
        },
        "temporal_score": 1.0,  # Single window = perfect temporal
        "entity_score": 1.0,    # Single window = perfect entity overlap
        "kill_chain_score": 1.0,  # Single window = perfect coherence
        "composite_score": 1.0,
        "kill_chain_phase": phase,
        "severity": severity,
        "mitre_techniques": [],
        "mitre_tactic": None,
        "attack_mitigations": [],
        "d3fend_coverage": {},
    }


async def correlate_anomalies(min_composite_score: float = 0.3) -> list[Incident]:
    """
    Load high-fidelity anomalies and correlate them into incidents.
    
    Args:
        min_composite_score: Minimum score to form correlation edge
        
    Returns:
        List of created Incident objects
    """
    logger.info("Loading high-fidelity anomaly windows...")
    
    async with get_session() as session:
        result = await session.execute(
            select(AnomalyWindow).where(AnomalyWindow.is_anomaly == True)
        )
        windows = list(result.scalars().all())
    
    if not windows:
        logger.warning("No high-fidelity anomaly windows found")
        return []
    
    logger.info(f"Found {len(windows)} high-fidelity windows to correlate")
    
    # Correlate and cluster
    incident_dicts = correlate_and_cluster(windows, min_composite_score)
    
    if not incident_dicts:
        logger.warning("No incidents formed from correlation")
        return []

    # Insert into database and get created objects with populated IDs
    incidents = await batch_insert_incidents(incident_dicts)

    return incidents
