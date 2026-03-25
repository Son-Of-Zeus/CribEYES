"""
MITRE ATT&CK classification with D3FEND integration.

Implements the 4-step workflow:
1. Identify ATT&CK techniques relevant to detected threats
2. Fetch ATT&CK Mitigations (via mitreattack-python in-process)
3. Map to D3FEND defensive capabilities (via D3FEND REST API)
4. Build D3FEND <-> ATT&CK coverage mapping
"""

from __future__ import annotations

import logging
import os
from typing import Any

import httpx
from mitreattack.stix20 import MitreAttackData
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.config import settings
from backend.app.db.models import AnomalyWindow, Event, Incident
from backend.app.db.store import get_session

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ATT&CK data loader (in-process via mitreattack-python)
# ---------------------------------------------------------------------------

class AttackDataLoader:
    """Lazily loads MitreAttackData from mitre-mcp's bundled STIX files.

    The mitre-mcp package downloads enterprise-attack.json on first run.
    We reuse that data file directly for in-process lookups — this avoids
    HTTP round-trips to the MCP server for simple queries like
    ``get_mitigations_mitigating_technique``.
    """

    _instance: MitreAttackData | None = None

    @classmethod
    def get(cls) -> MitreAttackData:
        if cls._instance is None:
            from mitre_mcp.config import Config as MitreConfig

            data_path = os.path.join(MitreConfig.get_data_dir(), "enterprise-attack.json")
            logger.info("Loading ATT&CK STIX data from %s", data_path)
            cls._instance = MitreAttackData(data_path)
        return cls._instance

    @classmethod
    def get_mitigations_for_technique(cls, attack_id: str) -> list[str]:
        """Return mitigations for a technique as ``["M1042 Disable or Remove Feature", ...]``.

        Uses mitreattack-python to look up the real ATT&CK relationships.
        """
        data = cls.get()
        technique = data.get_object_by_attack_id(attack_id, "attack-pattern")
        if not technique:
            logger.warning("Technique %s not found in ATT&CK data", attack_id)
            return []

        raw = data.get_mitigations_mitigating_technique(technique["id"])
        mitigations: list[str] = []
        for entry in raw:
            obj = entry["object"]
            mitre_id = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    mitre_id = ref.get("external_id", "")
                    break
            name = obj.get("name", "")
            mitigations.append(f"{mitre_id} {name}".strip())

        return mitigations

    @classmethod
    def get_techniques_by_tactic(cls, tactic_name: str) -> list[dict[str, str]]:
        """Return techniques under a tactic as ``[{"id": "T1059.001", "name": "...", "tactic": "..."}]``."""
        data = cls.get()
        all_techniques = data.get_techniques(remove_revoked_deprecated=True)
        results: list[dict[str, str]] = []
        for t in all_techniques:
            # Check kill chain phases
            for phase in t.get("kill_chain_phases", []):
                if phase.get("phase_name", "").replace("-", " ").title() == tactic_name:
                    mitre_id = ""
                    for ref in t.get("external_references", []):
                        if ref.get("source_name") == "mitre-attack":
                            mitre_id = ref.get("external_id", "")
                            break
                    if mitre_id:
                        results.append({
                            "id": mitre_id,
                            "name": t.get("name", ""),
                            "tactic": tactic_name,
                        })
                    break
        return results


# ---------------------------------------------------------------------------
# D3FEND client (public REST API)
# ---------------------------------------------------------------------------

class D3FendClient:
    """Client for the D3FEND public REST API.

    The API returns SPARQL-style bindings under
    ``off_to_def.results.bindings``, each with ``def_tech_id``,
    ``def_tech_label``, and ``def_tactic_label`` wrapped as
    ``{"type": "literal", "value": "..."}`` objects.
    """

    BASE_URL = "https://d3fend.mitre.org/api"

    def __init__(self) -> None:
        self._cache: dict[str, Any] = {}

    async def get_d3fend_for_attack(self, technique_id: str) -> list[dict[str, Any]]:
        """Get D3FEND countermeasures for an ATT&CK technique.

        Returns:
            De-duplicated list of D3FEND defensive techniques.
        """
        cache_key = f"d3fend_for_{technique_id}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        url = f"{self.BASE_URL}/offensive-technique/attack/{technique_id}.json"

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(url)

                if response.status_code == 404:
                    logger.debug("No D3FEND mapping for %s", technique_id)
                    self._cache[cache_key] = []
                    return []

                response.raise_for_status()
                data = response.json()

                # Parse SPARQL-style bindings from the off_to_def section
                bindings = (
                    data
                    .get("off_to_def", {})
                    .get("results", {})
                    .get("bindings", [])
                )

                seen: set[str] = set()
                countermeasures: list[dict[str, Any]] = []
                for binding in bindings:
                    d3fend_id = binding.get("def_tech_id", {}).get("value", "")
                    d3fend_name = binding.get("def_tech_label", {}).get("value", "")
                    d3fend_tactic = binding.get("def_tactic_label", {}).get("value", "")

                    if d3fend_id and d3fend_id not in seen:
                        seen.add(d3fend_id)
                        countermeasures.append({
                            "id": d3fend_id,
                            "name": d3fend_name,
                            "tactic": d3fend_tactic,
                        })

                self._cache[cache_key] = countermeasures
                return countermeasures

        except Exception as e:
            logger.error("Failed to fetch D3FEND for %s: %s", technique_id, e)
            self._cache[cache_key] = []
            return []


# ---------------------------------------------------------------------------
# Simplified technique database (heuristic classification by tactic)
# ---------------------------------------------------------------------------

SIMPLIFIED_TECHNIQUES = [
    {"id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution"},
    {"id": "T1059.003", "name": "Command and Scripting Interpreter: Windows Command Shell", "tactic": "Execution"},
    {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"},
    {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"},
    {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"},
    {"id": "T1003", "name": "OS Credential Dumping", "tactic": "Credential Access"},
    {"id": "T1087", "name": "Account Discovery", "tactic": "Discovery"},
]


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

async def classify_incident(incident: Incident) -> dict[str, Any]:
    """Classify an incident using heuristic technique mapping.

    Uses the kill chain phase from correlation to identify matching ATT&CK
    techniques, then fetches real mitigations via mitreattack-python and
    D3FEND countermeasures via the D3FEND REST API.
    """
    phase = incident.kill_chain_phase

    # Find matching techniques by phase/tactic
    matching_techniques = [
        t for t in SIMPLIFIED_TECHNIQUES
        if t["tactic"] == phase
    ]

    # Try keyword prefix matching as secondary heuristic
    if not matching_techniques and phase:
        tactic_keywords = {
            "Execution": ["T1059"],
            "Credential Access": ["T1110", "T1003"],
            "Command and Control": ["T1071"],
            "Exfiltration": ["T1041", "T1048"],
        }

        for keyword in tactic_keywords.get(phase, []):
            matching_techniques = [
                t for t in SIMPLIFIED_TECHNIQUES
                if t["id"].startswith(keyword)
            ]
            if matching_techniques:
                break

    if not matching_techniques:
        logger.warning(
            "No MITRE technique matched for incident %s (kill_chain_phase=%r). "
            "Leaving unclassified.",
            incident.incident_id[:8], phase,
        )
        return {
            "mitre_techniques": [],
            "mitre_tactic": None,
            "attack_mitigations": [],
            "d3fend_coverage": {},
        }

    primary_technique = matching_techniques[0]
    tactic = primary_technique["tactic"]

    # --- Real mitigations via mitreattack-python ---
    try:
        attack_mitigations = AttackDataLoader.get_mitigations_for_technique(
            primary_technique["id"]
        )
    except Exception as e:
        logger.error("Failed to load ATT&CK mitigations for %s: %s", primary_technique["id"], e)
        attack_mitigations = []

    # --- D3FEND countermeasures via REST API ---
    d3fend_client = D3FendClient()
    d3fend_countermeasures = await d3fend_client.get_d3fend_for_attack(primary_technique["id"])

    has_d3fend = len(d3fend_countermeasures) > 0

    coverage_map: dict[str, Any] = {
        "attack_techniques": [
            {
                "id": primary_technique["id"],
                "name": primary_technique["name"],
                "tactic": tactic,
                "attack_mitigations": attack_mitigations,
                "d3fend_countermeasures": d3fend_countermeasures,
                "has_d3fend": has_d3fend,
            }
        ],
        "d3fend_coverage": {},
        "attack_only_mitigations": attack_mitigations if not has_d3fend else [],
    }

    # Organize D3FEND by tactic
    if has_d3fend:
        for cm in d3fend_countermeasures:
            tactic_name = cm.get("tactic", "Unknown")
            if tactic_name not in coverage_map["d3fend_coverage"]:
                coverage_map["d3fend_coverage"][tactic_name] = []
            coverage_map["d3fend_coverage"][tactic_name].append(cm["id"])

    return {
        "mitre_techniques": [primary_technique["id"]],
        "mitre_tactic": tactic,
        "attack_mitigations": attack_mitigations,
        "d3fend_coverage": coverage_map,
    }


async def classify_all_incidents() -> list[Incident]:
    """Classify all unclassified incidents.

    Returns:
        List of updated Incident objects
    """
    logger.info("Classifying all incidents...")

    async with get_session() as session:
        result = await session.execute(select(Incident))
        incidents = list(result.scalars().all())

    if not incidents:
        logger.warning("No incidents to classify")
        return []

    logger.info("Classifying %d incidents...", len(incidents))

    for incident in incidents:
        if incident.mitre_techniques or incident.mitre_tactic is not None:
            continue

        classification = await classify_incident(incident)

        incident.mitre_techniques = classification["mitre_techniques"]
        incident.mitre_tactic = classification["mitre_tactic"] or "Unclassified"
        incident.attack_mitigations = classification["attack_mitigations"]
        incident.d3fend_coverage = classification["d3fend_coverage"]

        logger.info(
            "Classified incident %s: %s (%s)",
            incident.incident_id[:8],
            incident.mitre_techniques,
            incident.mitre_tactic,
        )

    async with get_session() as session:
        for incident in incidents:
            await session.merge(incident)

    logger.info("Classification complete for %d incidents", len(incidents))
    return incidents


async def get_enriched_mitigations(incident: Incident) -> dict[str, Any]:
    """Get enriched mitigations for an incident.

    Returns full ATT&CK Mitigations + D3FEND capabilities.
    """
    return {
        "attack_techniques": incident.mitre_techniques or [],
        "attack_mitigations": incident.attack_mitigations or [],
        "d3fend_coverage": incident.d3fend_coverage or {},
    }
