"""Stage 4: Response Playbook Generation using LangGraph dual-agent system.

This module implements the playbook generation pipeline with:
- Response Agent: Generates step-by-step remediation playbooks
- Grounding Critic: Validates playbooks against evidence and D3FEND mappings
- Cyclic revision: Playbooks are refined until accepted or max revisions reached
"""

from backend.app.response.prompts import (
    RESPONSE_AGENT_SYSTEM,
    GROUNDING_CRITIC_SYSTEM,
    RESPONSE_AGENT_REVISION,
)
from backend.app.response.agents import (
    PlaybookState,
    build_playbook_graph,
    response_agent_node,
    grounding_critic_node,
)
from backend.app.response.playbook import (
    format_incident_for_llm,
    generate_playbook_for_incident,
    get_latest_playbook_for_incident,
    generate_playbooks_for_all_incidents,
)

__all__ = [
    # Prompts
    "RESPONSE_AGENT_SYSTEM",
    "GROUNDING_CRITIC_SYSTEM",
    "RESPONSE_AGENT_REVISION",
    # Agents
    "PlaybookState",
    "build_playbook_graph",
    "response_agent_node",
    "grounding_critic_node",
    # Playbook
    "format_incident_for_llm",
    "generate_playbook_for_incident",
    "get_latest_playbook_for_incident",
    "generate_playbooks_for_all_incidents",
]
