"""LangGraph agents for playbook generation with Response Agent + Grounding Critic cycle."""

import json
import logging
from typing import Any, TypedDict, Annotated, Sequence

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, AIMessage
from langgraph.graph import StateGraph, END
from langgraph.graph.message import add_messages
import litellm

from backend.app.config import settings
from backend.app.response.prompts import (
    RESPONSE_AGENT_SYSTEM,
    GROUNDING_CRITIC_SYSTEM,
    RESPONSE_AGENT_REVISION,
)

logger = logging.getLogger(__name__)


def _langchain_role_to_litellm(role: str) -> str:
    """Map LangChain message types to LiteLLM/OpenAI role names."""
    return {"human": "user", "ai": "assistant", "system": "system"}.get(role, role)


class PlaybookState(TypedDict):
    """State for the playbook generation graph."""
    incident_id: str
    incident_summary: str
    evidence: str
    citation_map: dict[str, str]        # EVT-N -> actual event UUID
    valid_citation_keys: list[str]      # ["EVT-1", "EVT-2", ...]
    mitre_techniques: list[dict[str, Any]]
    entities: dict[str, list[str]]
    d3fend_coverage: dict[str, Any]
    playbook_draft: str
    grounding_notes: str
    revision_count: int
    accepted: bool
    messages: Annotated[Sequence[BaseMessage], add_messages]
    final_playbook: str | None
    event_citations: list[str]


def response_agent_node(state: PlaybookState) -> PlaybookState:
    """Generate or revise playbook based on critic feedback."""
    logger.info(f"Response Agent: Generating playbook for incident {state['incident_id']} (revision {state['revision_count']})")
    
    is_revision = state["revision_count"] > 0
    
    # Build the context message
    if is_revision:
        system_prompt = RESPONSE_AGENT_REVISION
        context = f"""
## Previous Draft
{state['playbook_draft']}

## Critic Feedback
{state['grounding_notes']}

Please revise the playbook to address all issues.
"""
    else:
        system_prompt = RESPONSE_AGENT_SYSTEM
        valid_keys = ", ".join(state["valid_citation_keys"]) if state["valid_citation_keys"] else "none"
        context = f"""
## Incident Summary
{state['incident_summary']}

## Affected Entities
- Users: {', '.join(state['entities'].get('users', [])) or '(none detected)'}
- Hosts: {', '.join(state['entities'].get('hosts', [])) or '(none detected)'}
- IPs: {', '.join(state['entities'].get('ips', [])) or '(none detected)'}

## MITRE ATT&CK Techniques
{json.dumps(state['mitre_techniques'], indent=2)}

## ATT&CK↔D3FEND Coverage Map
{json.dumps(state['d3fend_coverage'], indent=2)}

## Evidence Events
{state['evidence']}

## Valid Citation Keys
You MUST only use these citation keys: {valid_keys}
Do NOT invent event IDs. Reference events as [EVT-1], [EVT-2], etc.

Generate the incident response playbook now.
"""
    
    messages = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=context),
    ]
    
    try:
        response = litellm.completion(
            model=settings.litellm_model,
            messages=[{"role": _langchain_role_to_litellm(m.type), "content": m.content} for m in messages],
            temperature=0.3,
            max_tokens=4000,
        )
        
        playbook_content = response.choices[0].message.content
        
        # Extract citations (EVT-N keys → real UUIDs)
        event_citations = extract_event_citations(playbook_content, state.get("citation_map"))
        
        logger.info(f"Response Agent: Generated playbook with {len(event_citations)} event citations")
        
        return {
            **state,
            "playbook_draft": playbook_content,
            "messages": state["messages"] + messages + [AIMessage(content=playbook_content)],
            "event_citations": event_citations,
        }
    except Exception as e:
        logger.error(f"Response Agent failed: {e}")
        raise


def grounding_critic_node(state: PlaybookState) -> PlaybookState:
    """Validate playbook against evidence and D3FEND mappings."""
    logger.info(f"Grounding Critic: Validating playbook for incident {state['incident_id']}")
    
    valid_keys = ", ".join(state["valid_citation_keys"]) if state["valid_citation_keys"] else "none"
    context = f"""
## Generated Playbook Draft
{state['playbook_draft']}

## Original Evidence
{state['evidence']}

## Valid Citation Keys
The ONLY valid citation keys are: {valid_keys}
Any other event ID or citation key is hallucinated and must be flagged.

## MITRE Techniques
{json.dumps(state['mitre_techniques'], indent=2)}

## D3FEND Coverage Map
{json.dumps(state['d3fend_coverage'], indent=2)}

Validate this playbook and return your JSON verdict.
"""
    
    messages = [
        SystemMessage(content=GROUNDING_CRITIC_SYSTEM),
        HumanMessage(content=context),
    ]
    
    max_critic_attempts = 2
    last_error: Exception | None = None

    for attempt in range(max_critic_attempts):
        try:
            response = litellm.completion(
                model=settings.litellm_model,
                messages=[{"role": _langchain_role_to_litellm(m.type), "content": m.content} for m in messages],
                temperature=0.1,
                max_tokens=2000,
            )

            critic_content = response.choices[0].message.content

            # Parse JSON from response (handles markdown blocks + sanitization)
            json_str = extract_json_from_response(critic_content)
            critic_result = json.loads(json_str)

            accepted = critic_result.get("accepted", False)
            issues = critic_result.get("issues", [])
            revision_notes = critic_result.get("revision_notes", "")

            logger.info(f"Grounding Critic: accepted={accepted}, issues={len(issues)}")

            return {
                **state,
                "grounding_notes": revision_notes,
                "accepted": accepted,
                "messages": state["messages"] + messages + [AIMessage(content=critic_content)],
                "revision_count": state["revision_count"] + 1,
            }
        except json.JSONDecodeError as e:
            last_error = e
            logger.warning(f"Grounding Critic JSON parse failed (attempt {attempt + 1}/{max_critic_attempts}): {e}")
            # Retry — the LLM may produce valid JSON on the next attempt
            continue
        except Exception as e:
            last_error = e
            logger.error(f"Grounding Critic failed: {e}")
            break

    # All attempts failed — reject the playbook so it gets revised,
    # rather than silently accepting an unvalidated draft
    logger.error("Grounding Critic exhausted retries. Rejecting playbook for revision.")
    return {
        **state,
        "grounding_notes": (
            f"Critic validation failed after {max_critic_attempts} attempts: {last_error}. "
            "Playbook rejected — please ensure all claims are grounded in evidence and "
            "D3FEND/ATT&CK mappings are correct."
        ),
        "accepted": False,
        "revision_count": state["revision_count"] + 1,
    }


def should_revise(state: PlaybookState) -> str:
    """Determine if playbook needs revision or is complete."""
    if state["accepted"]:
        logger.info(f"Playbook accepted for incident {state['incident_id']}")
        return "end"
    
    max_revisions = getattr(settings, 'max_playbook_revisions', 3)
    if state["revision_count"] >= max_revisions:
        logger.warning(f"Max revisions ({max_revisions}) reached for incident {state['incident_id']}")
        return "end"
    
    logger.info(f"Playbook needs revision ({state['revision_count']}/{max_revisions})")
    return "revise"


def finalize_playbook_node(state: PlaybookState) -> PlaybookState:
    """Finalize the playbook and prepare for storage."""
    logger.info(f"Finalizing playbook for incident {state['incident_id']}")
    
    final_playbook = state["playbook_draft"]
    
    # Add footer with validation info
    footer = f"""

---
*Playbook generated by CRIBEyes Response Agent*
- Validation: {'PASSED' if state['accepted'] else 'MAX REVISIONS REACHED'}
- Revisions: {state['revision_count']}
- Event Citations: {len(state['event_citations'])}
"""
    
    final_playbook += footer
    
    return {
        **state,
        "final_playbook": final_playbook,
    }


def extract_event_citations(
    playbook: str,
    citation_map: dict[str, str] | None = None,
) -> list[str]:
    """Extract valid event UUIDs cited in the playbook via [EVT-N] keys.

    Args:
        playbook: The generated playbook markdown text.
        citation_map: Mapping of EVT-N keys to real event UUIDs.

    Returns:
        De-duplicated list of real event UUIDs that were cited.
    """
    import re

    if not citation_map:
        return []

    # Match [EVT-1], [EVT-2], etc.
    matches = re.findall(r'\[?(EVT-\d+)\]?', playbook, re.IGNORECASE)
    cited_uuids = []
    for key in set(matches):
        key_upper = key.upper()
        if key_upper in citation_map:
            cited_uuids.append(citation_map[key_upper])

    return list(set(cited_uuids))


def _sanitize_json_string(raw: str) -> str:
    """Fix common LLM JSON output issues that break ``json.loads``.

    Handles:
    - Unescaped backslashes (e.g. Windows paths ``C:\\Users\\...``)
    - Trailing commas before ``}`` or ``]``
    - Single-quoted strings (convert to double-quoted)
    """
    import re

    # Fix unescaped backslashes: replace single \ (not already \\) with \\
    # Match a backslash NOT followed by one of the valid JSON escape chars
    sanitized = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', raw)

    # Remove trailing commas before } or ]
    sanitized = re.sub(r',\s*([}\]])', r'\1', sanitized)

    return sanitized


def extract_json_from_response(response: str) -> str:
    """Extract and sanitize JSON from LLM response.

    Handles markdown code blocks, bare JSON objects, and common
    LLM output quirks (unescaped backslashes, trailing commas).
    """
    import re

    candidates: list[str] = []

    # Try to find JSON in code blocks first
    json_block_pattern = r'```(?:json)?\s*\n?(.*?)\n?```'
    block_matches = re.findall(json_block_pattern, response, re.DOTALL)
    candidates.extend(m.strip() for m in block_matches)

    # Try to find JSON between outermost curly braces
    json_pattern = r'\{.*\}'
    brace_matches = re.findall(json_pattern, response, re.DOTALL)
    candidates.extend(m.strip() for m in brace_matches)

    if not candidates:
        # Last resort: try the whole response
        candidates.append(response.strip())

    # Try each candidate, with and without sanitization
    for candidate in candidates:
        # Try raw first
        try:
            json.loads(candidate)
            return candidate
        except (json.JSONDecodeError, ValueError):
            pass

        # Try sanitized
        sanitized = _sanitize_json_string(candidate)
        try:
            json.loads(sanitized)
            return sanitized
        except (json.JSONDecodeError, ValueError):
            pass

    # Return best candidate even if it doesn't parse — the caller
    # will get a clear json.loads error with line/column info
    return _sanitize_json_string(candidates[0])


def build_playbook_graph() -> StateGraph:
    """Build the LangGraph state graph for playbook generation."""
    # Create the graph
    workflow = StateGraph(PlaybookState)
    
    # Add nodes
    workflow.add_node("response_agent", response_agent_node)
    workflow.add_node("grounding_critic", grounding_critic_node)
    workflow.add_node("finalize", finalize_playbook_node)
    
    # Add edges
    workflow.set_entry_point("response_agent")
    workflow.add_edge("response_agent", "grounding_critic")
    
    # Conditional edge from critic
    workflow.add_conditional_edges(
        "grounding_critic",
        should_revise,
        {
            "revise": "response_agent",  # Loop back for revision
            "end": "finalize",
        },
    )
    
    workflow.add_edge("finalize", END)
    
    return workflow.compile()
