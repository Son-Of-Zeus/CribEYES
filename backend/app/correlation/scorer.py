"""
Multi-dimensional scoring functions for anomaly correlation.

Implements the three correlation dimensions:
- Temporal proximity
- Entity overlap  
- Kill chain coherence
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import numpy as np


# Kill chain phases in order (from CLAUDE.md)
KILL_CHAIN_RANK = {
    "Reconnaissance": 1,
    "Resource Development": 2,
    "Initial Access": 3,
    "Execution": 4,
    "Persistence": 5,
    "Privilege Escalation": 6,
    "Defense Evasion": 7,
    "Credential Access": 8,
    "Discovery": 9,
    "Lateral Movement": 10,
    "Collection": 11,
    "Command and Control": 12,
    "Exfiltration": 13,
    "Impact": 14,
}


def temporal_proximity_score(
    window_a_start: datetime | None,
    window_a_end: datetime | None,
    window_b_start: datetime | None,
    window_b_end: datetime | None,
    max_gap_minutes: float = 60.0,
) -> float:
    """
    Calculate temporal proximity score between two windows.
    
    Score decays linearly with time gap between windows.
    1.0 = same time, 0.0 = gap > max_gap_minutes
    
    Args:
        window_a_start/end: Time range of first window
        window_b_start/end: Time range of second window
        max_gap_minutes: Maximum gap for non-zero score
        
    Returns:
        Score in [0, 1]
    """
    if window_a_end is None or window_b_start is None:
        return 0.0
    
    # Calculate gap between window_a end and window_b start
    if window_a_end <= window_b_start:
        gap = (window_b_start - window_a_end).total_seconds() / 60.0
    elif window_b_end is not None and window_b_end <= window_a_start:
        # window_b is before window_a
        gap = (window_a_start - window_b_end).total_seconds() / 60.0
    else:
        # Windows overlap
        return 1.0
    
    if gap > max_gap_minutes:
        return 0.0
    
    # Linear decay
    return 1.0 - (gap / max_gap_minutes)


def jaccard_similarity(set_a: set, set_b: set) -> float:
    """
    Calculate Jaccard similarity between two sets.
    
    J(A, B) = |A ∩ B| / |A ∪ B|
    """
    if not set_a and not set_b:
        return 1.0  # Both empty = identical
    
    intersection = len(set_a & set_b)
    union = len(set_a | set_b)
    
    if union == 0:
        return 0.0
    
    return intersection / union


def entity_overlap_score(
    entities_a: dict[str, Any],
    entities_b: dict[str, Any],
) -> float:
    """
    Calculate entity overlap score between two windows.
    
    Uses Jaccard similarity averaged across users, IPs, and hosts.
    
    Args:
        entities_a/b: Dicts with 'users', 'ips', 'hosts' lists
        
    Returns:
        Score in [0, 1]
    """
    # Convert lists to sets
    users_a = set(entities_a.get("users", []))
    users_b = set(entities_b.get("users", []))
    
    ips_a = set(entities_a.get("ips", []))
    ips_b = set(entities_b.get("ips", []))
    
    hosts_a = set(entities_a.get("hosts", []))
    hosts_b = set(entities_b.get("hosts", []))
    
    # Calculate Jaccard for each entity type
    user_sim = jaccard_similarity(users_a, users_b)
    ip_sim = jaccard_similarity(ips_a, ips_b)
    host_sim = jaccard_similarity(hosts_a, hosts_b)
    
    # Average across entity types
    return (user_sim + ip_sim + host_sim) / 3.0


def infer_kill_chain_phase(
    sourcetypes: list[str] | None,
    event_categories: list[str] | None,
    event_actions: list[str] | None = None,
) -> str | None:
    """
    Infer kill chain phase from sourcetype, event categories, and event actions.

    Uses a priority-ordered cascade:
      1. Action-based rules (most specific signal)
      2. Sourcetype + category combinations
      3. Sourcetype-only heuristics
      4. Category-only fallbacks

    Args:
        sourcetypes: Log sourcetypes seen in this window (e.g. ["suricata", "zeek"])
        event_categories: ECS event.category values (e.g. ["network", "process"])
        event_actions: ECS event.action values (e.g. ["dns_query", "login_failure"])

    Returns:
        Kill chain phase name or None if undetermined.
    """
    sourcetypes = sourcetypes or []
    categories = set(event_categories or [])
    actions = set(a.lower() for a in (event_actions or []))
    st_lower = {st.lower() for st in sourcetypes}

    # Helper: check if any sourcetype contains a substring
    def _st_match(*keywords: str) -> bool:
        return any(kw in st for kw in keywords for st in st_lower)

    # ── 1. Action-based rules (most specific) ─────────────────────────

    # Reconnaissance / Discovery
    recon_actions = {"port_scan", "network_scan", "host_discovery", "service_scan"}
    discovery_actions = {
        "account_discovery", "system_info", "permission_groups",
        "network_share_discovery", "remote_system_discovery",
        "process_listing", "query_registry",
    }
    if actions & recon_actions:
        return "Reconnaissance"
    if actions & discovery_actions:
        return "Discovery"

    # Credential Access
    cred_actions = {
        "login_failure", "brute_force", "credential_dump",
        "password_spray", "kerberoasting", "pass_the_hash",
        "lsass_access", "sam_dump", "ntds_dump", "mimikatz",
    }
    if actions & cred_actions:
        return "Credential Access"

    # Privilege Escalation
    privesc_actions = {
        "privilege_escalation", "token_manipulation",
        "token_impersonation", "setuid", "sudo", "uac_bypass",
        "runas", "named_pipe_impersonation",
    }
    if actions & privesc_actions:
        return "Privilege Escalation"

    # Defense Evasion
    evasion_actions = {
        "log_cleared", "event_log_cleared", "file_deleted",
        "timestomp", "masquerading", "indicator_removal",
        "disable_security", "obfuscation", "process_injection",
        "rootkit", "hidden_file",
    }
    if actions & evasion_actions:
        return "Defense Evasion"

    # Lateral Movement
    lateral_actions = {
        "lateral_movement", "remote_login", "remote_execution",
        "psexec", "wmi_execution", "rdp_connection", "ssh_connection",
        "smb_connection", "dcom_execution", "winrm",
    }
    if actions & lateral_actions:
        return "Lateral Movement"

    # Persistence
    persistence_actions = {
        "service_installed", "scheduled_task", "registry_modified",
        "startup_item", "bootkit", "implant", "backdoor",
        "account_created", "cron_job", "autorun",
    }
    if actions & persistence_actions:
        return "Persistence"

    # Exfiltration
    exfil_actions = {
        "exfiltration", "data_transfer", "upload", "data_staged",
        "archive_collected", "dns_exfil",
    }
    if actions & exfil_actions:
        return "Exfiltration"

    # Collection
    collection_actions = {
        "screen_capture", "keylog", "clipboard", "audio_capture",
        "email_collection", "data_from_local",
    }
    if actions & collection_actions:
        return "Collection"

    # Execution (action-level)
    exec_actions = {
        "process_creation", "script_execution", "command_execution",
        "powershell", "wscript", "cscript", "mshta", "regsvr32",
        "rundll32", "certutil",
    }
    if actions & exec_actions:
        return "Execution"

    # C2 (action-level)
    c2_actions = {
        "dns_query", "http_request", "beacon", "c2_communication",
        "encrypted_channel", "proxy", "tunnel",
        # Suricata / Zeek event types that appear as actions
        "fileinfo", "http", "tls", "dns",
    }
    if actions & c2_actions:
        return "Command and Control"

    # ── 2. Sourcetype + category combinations ─────────────────────────

    # Sysmon — rich endpoint telemetry
    if _st_match("sysmon"):
        if "process" in categories:
            return "Execution"
        if "file" in categories:
            return "Persistence"
        if "registry" in categories:
            return "Persistence"
        if "network" in categories:
            return "Command and Control"
        if "dns" in categories:
            return "Command and Control"
        return "Execution"  # sysmon default

    # Suricata / Snort — network IDS
    if _st_match("suricata", "snort", "ids", "ips"):
        if "intrusion_detection" in categories:
            return "Initial Access"
        return "Command and Control"  # network IDS default

    # Zeek (Bro) — network analysis
    if _st_match("zeek", "bro"):
        if "dns" in categories:
            return "Command and Control"
        if "file" in categories:
            return "Command and Control"
        return "Command and Control"  # zeek default

    # CrowdStrike Falcon — endpoint detection
    if _st_match("crowdstrike", "falcon", "cs:"):
        if "process" in categories:
            return "Execution"
        if "authentication" in categories:
            return "Credential Access"
        return "Execution"  # falcon default

    # Windows Event Logs
    if _st_match("wineventlog", "xmlwineventlog", "security", "microsoft-windows"):
        if "authentication" in categories:
            return "Credential Access"
        if "process" in categories:
            return "Execution"
        if "iam" in categories:
            return "Persistence"
        return "Credential Access"  # windows security default

    # PowerShell logs
    if _st_match("powershell", "scriptblock"):
        return "Execution"

    # osquery — endpoint enumeration
    if _st_match("osquery"):
        return "Discovery"

    # Cloud audit (AWS CloudTrail, Azure, GCP)
    if _st_match("cloudtrail", "azure", "gcp_audit"):
        if "iam" in categories:
            return "Persistence"
        if "authentication" in categories:
            return "Initial Access"
        return "Discovery"

    # Linux audit
    if _st_match("auditd", "audit", "linux"):
        if "authentication" in categories:
            return "Credential Access"
        if "process" in categories:
            return "Execution"
        return "Execution"

    # ── 3. Category-only fallbacks ────────────────────────────────────

    if "authentication" in categories:
        return "Credential Access"

    if "intrusion_detection" in categories:
        return "Initial Access"

    if "malware" in categories:
        return "Execution"

    if "dns" in categories:
        return "Command and Control"

    if "web" in categories:
        return "Command and Control"

    if "network" in categories:
        return "Command and Control"

    if "registry" in categories:
        return "Persistence"

    if "file" in categories:
        return "Defense Evasion"

    if "iam" in categories:
        return "Persistence"

    if "process" in categories:
        return "Execution"

    if "configuration" in categories:
        return "Defense Evasion"

    return None


def kill_chain_coherence_score(phases: list[str | None]) -> float:
    """
    Calculate kill chain coherence score for a sequence of phases.
    
    Uses the formula from CLAUDE.md:
    coherence = sum(I(R(e_{i+1}) >= R(e_i))) / Total Transitions
    
    This measures what fraction of phase transitions follow the
    expected kill chain progression (forward or same phase).
    
    Args:
        phases: List of kill chain phase names (may contain None)
        
    Returns:
        Score in [0, 1]
    """
    # Filter out None values
    valid_phases = [p for p in phases if p is not None]
    
    if len(valid_phases) < 2:
        return 1.0  # Single phase is perfectly coherent
    
    transitions = 0
    valid_progressions = 0
    
    for i in range(len(valid_phases) - 1):
        phase_a = valid_phases[i]
        phase_b = valid_phases[i + 1]
        
        rank_a = KILL_CHAIN_RANK.get(phase_a, 0)
        rank_b = KILL_CHAIN_RANK.get(phase_b, 0)
        
        transitions += 1
        if rank_b >= rank_a:
            valid_progressions += 1
    
    if transitions == 0:
        return 1.0
    
    return valid_progressions / transitions


def composite_score(
    temporal: float,
    entity: float,
    coherence: float,
    weights: tuple[float, float, float] = (0.4, 0.4, 0.2),
) -> float:
    """
    Calculate composite correlation score.
    
    Args:
        temporal: Temporal proximity score
        entity: Entity overlap score
        coherence: Kill chain coherence score
        weights: Weight tuple (temporal, entity, coherence)
        
    Returns:
        Weighted composite score in [0, 1]
    """
    w_temp, w_ent, w_coh = weights
    return w_temp * temporal + w_ent * entity + w_coh * coherence
