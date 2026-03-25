"""
Entity relation graph for UEBA (User and Entity Behavior Analytics).

Builds a knowledge graph of entity co-occurrences within incidents.
"""

from __future__ import annotations

import logging
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.db.models import AnomalyWindow, Incident
from backend.app.db.store import get_session

logger = logging.getLogger(__name__)


class EntityRelationGraph:
    """
    Knowledge graph of entity relationships derived from incident data.
    
    Nodes: typed entities (user, ip, host)
    Edges: co-occurrences within incident windows
    """
    
    def __init__(self):
        self.graph: nx.Graph = nx.Graph()
    
    def add_entity(self, entity_type: str, entity_value: str, incident_id: str | None = None) -> None:
        """Add an entity node to the graph."""
        node_id = f"{entity_type}:{entity_value}"
        
        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                entity_type=entity_type,
                entity_value=entity_value,
                incidents=set(),
            )
        
        if incident_id:
            self.graph.nodes[node_id]["incidents"].add(incident_id)
    
    def add_cooccurrence(
        self,
        entity_type_a: str,
        entity_value_a: str,
        entity_type_b: str,
        entity_value_b: str,
        incident_id: str,
        weight: float = 1.0,
    ) -> None:
        """Add a co-occurrence edge between two entities."""
        node_a = f"{entity_type_a}:{entity_value_a}"
        node_b = f"{entity_type_b}:{entity_value_b}"
        
        # Add nodes if not exist
        self.add_entity(entity_type_a, entity_value_a, incident_id)
        self.add_entity(entity_type_b, entity_value_b, incident_id)
        
        # Add or update edge
        if self.graph.has_edge(node_a, node_b):
            self.graph[node_a][node_b]["weight"] += weight
            self.graph[node_a][node_b]["incidents"].add(incident_id)
        else:
            self.graph.add_edge(
                node_a,
                node_b,
                weight=weight,
                incidents={incident_id},
            )
    
    def build_from_incident(self, incident: Incident, windows: list[AnomalyWindow]) -> None:
        """
        Build graph edges from a single incident and its windows.
        
        Creates edges between all entity pairs that co-occur in windows.
        """
        incident_id = incident.incident_id
        
        for window in windows:
            entities = window.entities or {}
            
            users = entities.get("users", [])
            ips = entities.get("ips", [])
            hosts = entities.get("hosts", [])
            
            # Add all entities
            for user in users:
                self.add_entity("user", user, incident_id)
            for ip in ips:
                self.add_entity("ip", ip, incident_id)
            for host in hosts:
                self.add_entity("host", host, incident_id)
            
            # Add co-occurrence edges within each category
            for i, user_a in enumerate(users):
                for user_b in users[i + 1:]:
                    self.add_cooccurrence("user", user_a, "user", user_b, incident_id)
            
            for i, ip_a in enumerate(ips):
                for ip_b in ips[i + 1:]:
                    self.add_cooccurrence("ip", ip_a, "ip", ip_b, incident_id)
            
            for i, host_a in enumerate(hosts):
                for host_b in hosts[i + 1:]:
                    self.add_cooccurrence("host", host_a, "host", host_b, incident_id)
            
            # Add cross-category edges
            for user in users:
                for ip in ips:
                    self.add_cooccurrence("user", user, "ip", ip, incident_id)
                for host in hosts:
                    self.add_cooccurrence("user", user, "host", host, incident_id)
            
            for ip in ips:
                for host in hosts:
                    self.add_cooccurrence("ip", ip, "host", host, incident_id)
    
    def get_entity_risk_score(self, entity_type: str, entity_value: str) -> float:
        """
        Calculate risk score for an entity using degree centrality.
        
        Higher degree = more connections to other suspicious entities = higher risk.
        
        Returns:
            Normalized risk score in [0, 1]
        """
        node_id = f"{entity_type}:{entity_value}"
        
        if node_id not in self.graph:
            return 0.0
        
        # Use degree centrality as risk proxy
        degree = self.graph.degree(node_id)
        max_degree = max((self.graph.degree(n) for n in self.graph.nodes()), default=1)
        
        if max_degree == 0:
            return 0.0
        
        return degree / max_degree
    
    def get_related_entities(
        self,
        entity_type: str,
        entity_value: str,
        min_weight: float = 1.0,
    ) -> list[dict[str, Any]]:
        """
        Get all entities related to a given entity.
        
        Returns:
            List of related entity info dicts
        """
        node_id = f"{entity_type}:{entity_value}"
        
        if node_id not in self.graph:
            return []
        
        related = []
        for neighbor_id in self.graph.neighbors(node_id):
            edge_data = self.graph[node_id][neighbor_id]
            
            if edge_data.get("weight", 0) >= min_weight:
                neighbor_data = self.graph.nodes[neighbor_id]
                related.append({
                    "entity_type": neighbor_data.get("entity_type"),
                    "entity_value": neighbor_data.get("entity_value"),
                    "weight": edge_data.get("weight", 1.0),
                    "incidents": list(neighbor_data.get("incidents", set())),
                })
        
        return related
    
    def to_dict(self) -> dict[str, Any]:
        """Serialize graph to dict for JSON/API."""
        nodes = []
        for node_id, data in self.graph.nodes(data=True):
            entity_type, entity_value = node_id.split(":", 1)
            nodes.append({
                "id": node_id,
                "entity_type": entity_type,
                "entity_value": entity_value,
                "risk_score": self.get_entity_risk_score(entity_type, entity_value),
                "incidents": list(data.get("incidents", set())),
            })
        
        edges = []
        for source, target, data in self.graph.edges(data=True):
            edges.append({
                "source": source,
                "target": target,
                "weight": data.get("weight", 1.0),
                "incidents": list(data.get("incidents", set())),
            })
        
        return {
            "nodes": nodes,
            "edges": edges,
            "stats": {
                "num_nodes": self.graph.number_of_nodes(),
                "num_edges": self.graph.number_of_edges(),
                "density": nx.density(self.graph) if self.graph.number_of_nodes() > 1 else 0,
            },
        }


async def build_entity_graph_for_incidents(incident_ids: list[str] | None = None) -> EntityRelationGraph:
    """
    Build entity graph from incidents and their windows.
    
    Args:
        incident_ids: Optional list of specific incidents to include.
                     If None, includes all incidents.
    
    Returns:
        Populated EntityRelationGraph
    """
    graph = EntityRelationGraph()
    
    async with get_session() as session:
        # Load incidents
        if incident_ids:
            result = await session.execute(
                select(Incident).where(Incident.incident_id.in_(incident_ids))
            )
        else:
            result = await session.execute(select(Incident))
        
        incidents = list(result.scalars().all())
        
        logger.info(f"Building entity graph for {len(incidents)} incidents...")
        
        for incident in incidents:
            # Load windows for this incident
            if incident.window_ids:
                result = await session.execute(
                    select(AnomalyWindow).where(
                        AnomalyWindow.window_id.in_(incident.window_ids)
                    )
                )
                windows = list(result.scalars().all())
                
                graph.build_from_incident(incident, windows)
    
    logger.info(
        f"Entity graph built: {graph.graph.number_of_nodes()} nodes, "
        f"{graph.graph.number_of_edges()} edges"
    )
    
    return graph
