"""
Universal log line parser.

Detects format automatically (JSON, XML, key=value, raw text) and
extracts a flat dict of field names → string values.  No format-specific
knowledge — just structural extraction.
"""

import json
import re
import xml.etree.ElementTree as ET
from typing import Any


def parse_line(raw: str) -> dict[str, Any]:
    """Parse a single raw log line into a flat key-value dict.

    Detection order:
        1. JSON  (starts with '{')
        2. XML   (starts with '<')
        3. Key=Value pairs  (at least 3 matches)
        4. Fallback — {"_raw": raw}

    Nested structures are flattened with dot notation
    (e.g. ``alert.signature``).
    """
    stripped = raw.strip()
    if not stripped:
        return {"_raw": raw}

    # 1. Try JSON
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            return _flatten(data)
        except (json.JSONDecodeError, ValueError):
            pass

    # 2. Try XML
    if stripped.startswith("<"):
        try:
            fields = _parse_xml(stripped)
            if fields:
                return fields
        except ET.ParseError:
            pass

    # 3. Try key=value
    kv = _parse_kv(stripped)
    if len(kv) >= 3:
        return kv

    # 4. Fallback
    return {"_raw": raw}


# ── helpers ────────────────────────────────────────────────────────────


def _flatten(obj: Any, prefix: str = "") -> dict[str, str]:
    """Flatten a nested dict/list into dot-separated string values."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}{k}" if not prefix else f"{prefix}.{k}"
            if isinstance(v, (dict, list)):
                out.update(_flatten(v, key))
            else:
                out[key] = str(v) if v is not None else ""
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            key = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                out.update(_flatten(v, key))
            else:
                out[key] = str(v) if v is not None else ""
    else:
        out[prefix] = str(obj) if obj is not None else ""
    return out


def _parse_xml(raw: str) -> dict[str, str] | None:
    """Extract fields from an XML log line into a flat dict.

    Handles Windows Event Log (with namespaces) and generic XML.
    """
    root = ET.fromstring(raw)

    # Strip namespace prefix from tag for cleaner field names
    def _strip_ns(tag: str) -> str:
        if "}" in tag:
            return tag.split("}", 1)[1]
        return tag

    fields: dict[str, str] = {}

    # Walk entire tree
    for elem in root.iter():
        tag = _strip_ns(elem.tag)

        # Attributes (e.g. TimeCreated/@SystemTime, Provider/@Name)
        for attr_name, attr_val in elem.attrib.items():
            if attr_name in ("xmlns",):
                continue
            key = f"{tag}.{attr_name}" if attr_name != "Name" or tag != "Data" else None
            if key:
                fields[key] = attr_val

        # Text content
        if elem.text and elem.text.strip():
            # Special: EventData/Data[@Name] → use @Name as field name
            if tag == "Data" and "Name" in elem.attrib:
                fields[elem.attrib["Name"]] = elem.text.strip()
            else:
                fields[tag] = elem.text.strip()

    return fields if fields else None


def _parse_kv(raw: str) -> dict[str, str]:
    """Extract key=value pairs from a log line."""
    # Handles key=value, key="quoted value", key='quoted value'
    pattern = r"""(\w+)=(?:"([^"]*?)"|'([^']*?)'|(\S+))"""
    matches = re.findall(pattern, raw)
    return {m[0]: m[1] or m[2] or m[3] for m in matches}
