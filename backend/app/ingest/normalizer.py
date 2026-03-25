"""
LLM-assisted schema inference and ECS normalization for log ingestion.

Flow:
    1. Auto-detect format and parse sample lines into flat key-value dicts
    2. Send parsed field names + sample values to LLM for ECS mapping
    3. Cache the mapping per sourcetype
    4. Apply mapping to ALL lines deterministically (no per-line LLM calls)
"""

import json
import logging
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from backend.app.db.models import Event
from backend.app.db.store import get_session

logger = logging.getLogger(__name__)


_SCHEMA_CACHE: dict[str, dict[str, str]] = {}

SYSMON_EVENTID_MAP = {
    "1": ("process_start", "process", "Execution"),
    "3": ("network_connection", "network", "Command and Control"),
    "7": ("image_loaded", "process", "Execution"),
    "11": ("file_created", "file", "Impact"),
    "4624": ("login_success", "authentication", "Initial Access"),
    "4625": ("login_failure", "authentication", "Credential Access"),
    "4688": ("process_start", "process", "Execution"),
    "4648": ("explicit_logon", "authentication", "Lateral Movement"),
    "4672": ("special_privilege_assigned", "authentication", "Privilege Escalation"),
    "4720": ("user_account_created", "authentication", "Persistence"),
    "4726": ("user_account_deleted", "authentication", "Impact"),
    "4732": ("member_added_to_security_group", "authentication", "Privilege Escalation"),
    "4756": ("member_added_to_universal_group", "authentication", "Privilege Escalation"),
}

ECS_FIELDS = [
    "timestamp", "event_kind", "event_category", "event_action",
    "event_severity", "source_ip", "source_port", "destination_ip",
    "destination_port", "user_name", "host_name", "host_os_name",
    "process_name", "network_bytes", "threat_indicator_type",
]


# ---------------------------------------------------------------------------
# YAML metadata
# ---------------------------------------------------------------------------

def parse_yaml_metadata(path: Path) -> list[dict[str, Any]]:
    """Parse a YAML metadata file from splunk/attack_data."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        if not data:
            return []

        datasets = []

        if "datasets" in data and isinstance(data["datasets"], list):
            for ds in data["datasets"]:
                sourcetype = ds.get("sourcetype")
                source = ds.get("source")
                file_path = ds.get("path")
                if sourcetype and source and file_path:
                    datasets.append({
                        "sourcetype": sourcetype,
                        "source": source,
                        "path": file_path,
                    })
        elif "dataset" in data:
            ds = data["dataset"]
            sourcetype = ds.get("sourcetype")
            source = ds.get("source")
            file_path = ds.get("path")
            if sourcetype and source and file_path:
                datasets.append({
                    "sourcetype": sourcetype,
                    "source": source,
                    "path": file_path,
                })

        return datasets
    except Exception as e:
        logger.warning(f"Failed to parse YAML {path}: {e}")
        return []


# ---------------------------------------------------------------------------
# LLM schema inference
# ---------------------------------------------------------------------------

def infer_schema_via_llm(
    sourcetype: str,
    parsed_samples: list[dict[str, str]],
) -> dict[str, str]:
    """One-shot LLM call: given *parsed* field names + values, return ECS mapping.

    Args:
        sourcetype: The log sourcetype string (for caching).
        parsed_samples: List of flat dicts from ``parsers.parse_line`` for
            a handful of sample lines.

    Returns:
        Dict mapping raw field names → ECS field names.
    """
    if sourcetype in _SCHEMA_CACHE:
        return _SCHEMA_CACHE[sourcetype]

    # Collect all unique field names across samples, with a sample value
    field_examples: dict[str, str] = {}
    for sample in parsed_samples:
        for k, v in sample.items():
            if k not in field_examples and v:
                field_examples[k] = str(v)[:120]  # truncate long values

    if not field_examples:
        logger.warning(f"No fields extracted from samples for {sourcetype}")
        _SCHEMA_CACHE[sourcetype] = {}
        return {}

    # Build a readable table for the LLM
    field_table = "\n".join(
        f"  {name}  =  {val}" for name, val in sorted(field_examples.items())
    )

    try:
        import litellm
        from backend.app.config import settings

        prompt = f"""You are a security log analyst. I parsed sample log lines from sourcetype "{sourcetype}" and extracted these field names with example values:

{field_table}

Map each raw field to the BEST matching ECS field. Here are the EXACT ECS field names and their definitions — use ONLY these names as values in your mapping:

  timestamp           — Event timestamp (ISO-8601 datetime string)
  event_kind          — "event", "alert", or "signal"
  event_category      — Category: "authentication", "network", "process", "file"
  event_action        — What happened: "login_success", "login_failure", "connection", "process_start", etc.
  event_severity      — Numeric severity 0-100
  source_ip           — Source/origin IP address (IPv4 or IPv6)
  source_port         — Source port number (integer)
  destination_ip      — Destination/target IP address
  destination_port    — Destination port number (integer)
  user_name           — Username or account name involved
  host_name           — Hostname or computer name where the event occurred
  host_os_name        — Operating system name
  process_name        — Process executable name or full path (e.g. cmd.exe, /usr/bin/bash)
  network_bytes       — Number of bytes transferred (integer)
  threat_indicator_type — Threat type or alert signature string

Rules:
- Only include fields that clearly match an ECS field. Skip ambiguous or irrelevant fields.
- If multiple raw fields map to the same ECS field, include all of them.
- Do NOT invent ECS field names. Use ONLY the exact names listed above.

Return ONLY a JSON object mapping raw field name → ECS field name. Example:
{{"TimeCreated.SystemTime": "timestamp", "Computer": "host_name", "User": "user_name"}}

No explanation, ONLY valid JSON."""

        response = litellm.completion(
            model=settings.litellm_model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            max_tokens=800,
        )

        content = response.choices[0].message.content.strip()

        # Strip markdown code fences
        if content.startswith("```json"):
            content = content[7:]
        if content.startswith("```"):
            content = content[3:]
        if content.endswith("```"):
            content = content[:-3]

        schema = json.loads(content.strip())

        _SCHEMA_CACHE[sourcetype] = schema
        logger.info(f"LLM inferred schema for '{sourcetype}': {schema}")
        return schema

    except Exception as e:
        logger.warning(f"Schema inference failed for {sourcetype}: {e}")
        _SCHEMA_CACHE[sourcetype] = {}
        return {}


# ---------------------------------------------------------------------------
# Timestamp parsing
# ---------------------------------------------------------------------------

def parse_timestamp(value: str | None) -> datetime | None:
    """Parse timestamp from any common format.

    Uses ``pd.to_datetime`` which handles nanosecond precision,
    timezone offsets, and all standard ISO 8601 variants.
    """
    if not value:
        return None
    try:
        import pandas as pd
        ts = pd.to_datetime(value, utc=True)
        return ts.to_pydatetime().replace(tzinfo=None)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Severity derivation
# ---------------------------------------------------------------------------

def derive_severity(event_id: str | None, event_action: str | None) -> int:
    """Derive ECS severity (0-100) from event data."""
    severity_map = {
        "4625": 80, "4624": 20, "4648": 60, "4672": 40,
        "4720": 70, "4726": 60, "4732": 70, "4756": 70,
    }

    if event_id and event_id in severity_map:
        return severity_map[event_id]

    if event_action:
        action_lower = event_action.lower()
        if "failure" in action_lower or "error" in action_lower:
            return 70
        if "success" in action_lower:
            return 20

    return 50


# ---------------------------------------------------------------------------
# ECS normalization
# ---------------------------------------------------------------------------

def normalize_to_ecs(
    raw_fields: dict[str, str],
    schema: dict[str, str],
    raw_line: str,
    sourcetype: str,
) -> dict[str, Any]:
    """Apply the LLM-inferred schema mapping to produce an ECS event.

    Handles timestamp parsing, Sysmon EventID mapping, severity derivation,
    and type coercion for port/bytes fields.
    """
    ecs: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "timestamp": None,
        "event_kind": "event",
        "event_category": None,
        "event_action": None,
        "event_severity": 0,
        "source_ip": None,
        "source_port": None,
        "destination_ip": None,
        "destination_port": None,
        "user_name": None,
        "host_name": None,
        "host_os_name": None,
        "process_name": None,
        "network_bytes": 0,
        "threat_indicator_type": None,
        "raw": raw_line,
        "sourcetype": sourcetype,
        "labels": {},
    }

    # Apply schema mapping (first non-empty value wins per ECS field)
    for raw_key, ecs_key in schema.items():
        if ecs_key not in ecs or raw_key not in raw_fields:
            continue

        value = raw_fields[raw_key]
        if not value:
            continue

        # Don't overwrite if already set by an earlier mapping
        if ecs_key == "timestamp":
            if ecs["timestamp"] is None:
                ecs["timestamp"] = parse_timestamp(value)
        elif ecs_key in ("source_port", "destination_port"):
            if ecs[ecs_key] is None:
                try:
                    ecs[ecs_key] = int(value)
                except (ValueError, TypeError):
                    pass
        elif ecs_key == "network_bytes":
            try:
                ecs["network_bytes"] = int(value)
            except (ValueError, TypeError):
                pass
        elif ecs_key == "event_severity":
            try:
                ecs["event_severity"] = int(value)
            except (ValueError, TypeError):
                pass
        else:
            if ecs[ecs_key] is None:
                ecs[ecs_key] = value

    # Sysmon EventID enrichment (action + category from known IDs)
    event_id_raw = raw_fields.get("EventID") or raw_fields.get("event_id")
    if event_id_raw and str(event_id_raw) in SYSMON_EVENTID_MAP:
        action, category, _ = SYSMON_EVENTID_MAP[str(event_id_raw)]
        if not ecs["event_action"]:
            ecs["event_action"] = action
        if not ecs["event_category"]:
            ecs["event_category"] = category

    # Severity derivation
    ecs["event_severity"] = derive_severity(
        str(event_id_raw) if event_id_raw else None,
        ecs["event_action"],
    )

    return ecs


# ---------------------------------------------------------------------------
# Directory ingestion
# ---------------------------------------------------------------------------

async def ingest_directory(data_dir: Path, batch_id: str) -> int:
    """Walk data directory, find YAML metadata, parse + normalize + insert.

    Universal flow (no format-specific branches):
        1. Read raw lines
        2. Parse sample lines with ``parsers.parse_line`` (auto-detects format)
        3. Send parsed field names to LLM for ECS mapping (once per sourcetype)
        4. Parse + normalize ALL lines using the mapping
        5. Insert into DB
    """
    from backend.app.ingest.parsers import parse_line

    total_ingested = 0

    yaml_files = list(data_dir.rglob("*.yml")) + list(data_dir.rglob("*.yaml"))

    for yaml_path in yaml_files:
        datasets = parse_yaml_metadata(yaml_path)
        if not datasets:
            continue

        base_dir = yaml_path.parent

        for ds in datasets:
            sourcetype = ds["sourcetype"]
            file_path = ds["path"]

            # Resolve path
            file_path_obj = Path(file_path)
            if file_path_obj.is_absolute():
                full_path = base_dir / file_path_obj.name
            else:
                full_path = base_dir / file_path

            if not full_path.exists():
                logger.warning(f"Log file not found: {full_path}")
                continue

            logger.info(f"Ingesting {full_path} (sourcetype={sourcetype})")

            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [line.strip() for line in f if line.strip()]
            except Exception as e:
                logger.warning(f"Failed to read {full_path}: {e}")
                continue

            # ── Step 1: Parse samples & infer schema via LLM ──
            sample_parsed = [parse_line(line) for line in lines[:10]]
            sample_parsed = [s for s in sample_parsed if s and "_raw" not in s]

            schema = infer_schema_via_llm(sourcetype, sample_parsed)
            logger.info(f"Schema for {sourcetype}: {len(schema)} field mappings")

            # ── Step 2: Parse all lines & normalize ──
            events_to_insert = []
            for line in lines:
                parsed = parse_line(line)
                if not parsed:
                    continue

                ecs = normalize_to_ecs(parsed, schema, line, sourcetype)
                ecs["ingestion_batch_id"] = batch_id
                events_to_insert.append(Event(**ecs))

            if events_to_insert:
                async with get_session() as session:
                    session.add_all(events_to_insert)

                total_ingested += len(events_to_insert)
                logger.info(f"Ingested {len(events_to_insert)} events from {full_path}")

    return total_ingested
