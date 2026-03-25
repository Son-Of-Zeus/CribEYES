# CRIBEyes - Cyber Incident Response in Banking

> Barclays HACK-O-HIRE-2026 | Team Pizza Index | SSN College of Engineering

## Project Overview

CRIBEyes is an autonomous cyber incident response tool that ingests security telemetry from Splunk datasets, detects anomalies, correlates them into attack clusters, classifies threats using MITRE ATT&CK, and generates step-by-step response playbooks via local LLMs.

**This is a Proof of Concept** - we use the [splunk/attack_data](https://github.com/splunk/attack_data) repository as our dataset and demonstrate the full pipeline end-to-end with a minimal agent visualization frontend.

## Architecture (4-Stage Pipeline)

```
Splunk attack_data (.log) → [1. Ingestion & Normalization] → Event DB (SQLite)
                                                                    ↓
                                                           [2. Feature Extraction + Anomaly Detection]
                                                                    ↓
                                                           [3. Correlation + Attack Classification]
                                                                    ↓
                                                           [4. LLM Playbook Generation] → Response Playbook
```

### Stage 1: Ingestion & Normalization
- **Data source**: [splunk/attack_data](https://github.com/splunk/attack_data) repository
  - Raw `.log` files stored via Git LFS (XmlWinEventLog, Sysmon, CrowdStrike Falcon sensor, etc.)
  - YAML metadata provides `sourcetype` and `source` for parsing — **ignore `mitre_technique` field** (we classify independently)
  - Folder structure organized by technique ID — **ignore folder names** as labels; treat all logs as unlabeled telemetry
  - YAML `mitre_technique` can optionally be used as **ground truth for validation** after our pipeline classifies
- LLM-assisted schema inference: sample N lines → infer parsing schema ONCE → apply regex/patterns for all subsequent logs
- Normalize to ECS (Elastic Common Schema) format
- Store in SQLite (`events` table)

### Stage 2: Feature Extraction + Anomaly Detection
- Aggregate events into time windows (1min / 5min configurable)
- Extract statistical features using tsfresh (trend, variance, periodicity, etc.)
- Run PyOD models (Isolation Forest primary, ECOD/LOF as alternatives)
- Fidelity scoring: only pass high-confidence outliers to anomaly corpus

### Stage 3: Anomaly Correlation + Attack Classification
- Inverted index lookup on shared entities (users, IPs, hosts)
- Temporal window pruning to eliminate exhaustive search
- Multi-dimensional scoring: temporal proximity + entity overlap + kill chain coherence
- Coherence Score = sum(I(R(e_{i+1}) >= R(e_i))) / Total Transitions
- Cluster anomalies into incidents
- Classify using MITRE ATT&CK technique mapping
- Maintain entity-relation knowledge graph for UEBA context

### Stage 4: Response Playbook Generation
- Response Generation Agent: produces playbook using MITRE D3FEND + domain knowledge
- Grounding Critiquing Agent: validates playbook against actual anomaly evidence (anti-hallucination)
- Output: step-by-step playbook with event citations and attack pattern identification

## Tech Stack

### Backend (Python)
- **FastAPI**: REST API server for log ingestion and pipeline endpoints
- **LiteLLM**: Model-agnostic LLM interface (switch between Ollama local models and remote APIs)
- **LangGraph**: Agent orchestration for playbook generation (Response Agent + Grounding Critic)
- **PyOD**: Anomaly detection (Isolation Forest, ECOD, LOF)
- **tsfresh**: Time-series feature extraction from event windows
- **Pandas / NumPy / Scikit-learn**: Data processing, correlation scoring, clustering
- **SQLite**: Event storage and anomaly corpus (PoC - swap to ES/Postgres for production)
- **FastMCP**: Expose pipeline stages as MCP tool endpoints (if needed)

### Frontend (Next.js) — Minimal
- **Next.js + React**: Minimal agent visualization UI
- **TailwindCSS**: Styling
- **Agent activity stream**: Real-time feed showing pipeline stages executing, LLM reasoning steps, anomalies found, clusters forming — like watching the agent think
- **Playbook display**: Final generated playbook rendered with event citations when pipeline completes
- No complex dashboards, no log upload UI, no graph editor — keep it lean

### LLM (via LiteLLM)
- Local: Ollama (llama3.1, mistral, glm4, etc.)
- Remote: any OpenAI-compatible API
- Config via environment variable: `LITELLM_MODEL=ollama/llama3.1:8b`

## Monorepo Structure

```
/
├── CLAUDE.md
├── pyproject.toml
├── prototype.py              # Original experimental code (keep as reference)
├── backend/
│   ├── app/
│   │   ├── main.py           # FastAPI app entry
│   │   ├── config.py         # Settings, LiteLLM model config
│   │   ├── ingest/
│   │   │   ├── normalizer.py # LLM-assisted schema inference + ECS normalization
│   │   │   └── parsers.py    # Generated regex parsers from schema inference
│   │   ├── detection/
│   │   │   ├── features.py   # tsfresh feature extraction
│   │   │   ├── anomaly.py    # PyOD anomaly detection engine
│   │   │   └── fidelity.py   # Fidelity scoring / threshold filtering
│   │   ├── correlation/
│   │   │   ├── scorer.py     # Multi-dim scoring (temporal, entity, kill-chain)
│   │   │   ├── cluster.py    # Incident cluster construction
│   │   │   └── graph.py      # Entity-relation knowledge graph (UEBA)
│   │   ├── classification/
│   │   │   └── mitre.py      # MITRE ATT&CK technique mapping
│   │   ├── response/
│   │   │   ├── agents.py     # LangGraph agent definitions
│   │   │   ├── playbook.py   # Playbook generation + grounding
│   │   │   └── prompts.py    # System prompts for Response Agent + Grounding Critic
│   │   ├── db/
│   │   │   ├── models.py     # SQLite schema (events, anomalies, clusters)
│   │   │   └── store.py      # DB operations
│   │   └── api/
│   │       ├── routes.py     # API endpoints
│   │       └── schemas.py    # Pydantic request/response models
│   ├── data/                     # splunk/attack_data logs (gitignored, downloaded separately)
│   └── tests/
├── frontend/
│   ├── package.json
│   ├── next.config.js
│   ├── tailwind.config.js
│   ├── src/
│   │   ├── app/              # Next.js app router (single page)
│   │   ├── components/
│   │   │   ├── stream/       # Agent activity stream (real-time pipeline feed)
│   │   │   └── playbook/     # Playbook display components
│   │   ├── lib/
│   │   │   └── api.ts        # Backend API client (SSE/WebSocket for streaming)
│   │   └── types/
│   │       └── index.ts      # TypeScript types matching backend schemas
│   └── public/
└── data/                     # Generated data from prototype.py
```

## Coding Conventions

### Python (Backend)
- Python 3.11+ with type hints on all function signatures
- Use `uv` as the package manager (already set up)
- Pydantic v2 for all data models and API schemas
- Async FastAPI endpoints where possible
- Keep pipeline stages decoupled: each stage reads from DB/previous output, writes its own output
- Use `logging` module, not print statements (prototype.py uses print - that's fine for reference)
- Environment config via `.env` file loaded with `pydantic-settings`

### TypeScript (Frontend)
- Next.js App Router (not pages router)
- TypeScript strict mode
- TailwindCSS for all styling, no CSS modules
- API calls through a centralized client (`lib/api.ts`)
- Components organized by feature, not by type

### General
- No data leaves the local environment in production mode
- All LLM calls go through LiteLLM - never call Ollama/OpenAI directly
- Dataset sourced from `splunk/attack_data` repo — raw logs cloned/downloaded into `backend/data/` — never commit real security logs
- `.env` file is gitignored

## ECS (Elastic Common Schema) - Normalized Event Format

All ingested logs are normalized to this structure before entering the pipeline:

```python
{
    "event_id": str,           # Unique event identifier
    "timestamp": str,          # ISO 8601
    "event.kind": str,         # "alert", "event", "signal"
    "event.category": str,     # "authentication", "network", "process", "file"
    "event.action": str,       # "login_success", "login_failure", "connection", etc.
    "event.severity": int,     # 0-100 normalized severity
    "source.ip": str,
    "source.port": int,
    "destination.ip": str,
    "destination.port": int,
    "user.name": str,
    "host.name": str,
    "host.os.name": str,
    "network.bytes": int,
    "process.name": str,
    "threat.indicator.type": str,  # Optional: enrichment
    "labels": dict,            # Arbitrary key-value metadata
    "raw": str,                # Original raw log line (preserved)
}
```

## MITRE ATT&CK Kill Chain Phases (for coherence scoring)

Ordinal ranks used in kill chain coherence calculation:
1. Reconnaissance
2. Resource Development
3. Initial Access
4. Execution
5. Persistence
6. Privilege Escalation
7. Defense Evasion
8. Credential Access
9. Discovery
10. Lateral Movement
11. Collection
12. Command and Control
13. Exfiltration
14. Impact

## Key Design Decisions

- **Schema-Once Normalization**: LLM infers schema from sample, then regex handles the rest. No repeated LLM calls per log.
- **Fidelity scoring**: PyOD anomaly scores are thresholded before correlation to reduce noise.
- **Dual-agent playbook**: Response Agent generates, Grounding Critic validates against evidence. Anti-hallucination.
- **Kill chain coherence score**: Not just temporal/entity overlap - we check if anomaly sequences follow plausible attack progression.
- **LiteLLM abstraction**: Single interface, swap models by changing env var. No vendor lock-in.

## Running the Project

```bash
# Backend
cd backend
uv sync
uv run uvicorn app.main:app --reload

# Frontend
cd frontend
npm install
npm run dev
```

## Environment Variables

```env
# .env (root)
LITELLM_MODEL=ollama/llama3.1:8b    # or gpt-4o, anthropic/claude-3-haiku, etc.
OLLAMA_BASE_URL=http://localhost:11434
DATABASE_URL=sqlite:///./cribeyes.db
LOG_LEVEL=INFO
```

## PoC Demo Scope

For the proof of concept, we demonstrate:
1. Ingest raw logs from [splunk/attack_data](https://github.com/splunk/attack_data) (Git LFS `.log` files)
2. Parse using sourcetype metadata from YAML, normalize to ECS, store in SQLite
3. Extract features + detect anomalies with PyOD
4. Correlate anomalies into incident clusters using multi-dim scoring
5. Independently classify attack type and map to MITRE ATT&CK (no peeking at folder labels)
6. Generate a response playbook via LLM for detected incidents
7. Stream agent activity to minimal frontend in real-time, display final playbook

What we DON'T need for PoC:
- Live Splunk API integration (we use static dataset files)
- Production-grade Elasticsearch/PostgreSQL (SQLite is fine)
- Complex dashboard / graph editor / log upload UI (minimal stream + playbook only)
- Autonomous playbook execution (human-in-the-loop only)
- Cross-incident pattern memory (future scope)
