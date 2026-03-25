# CRIBEyes Implementation Plan

## Context

Building the full CRIBEyes autonomous cyber incident response tool for the Barclays HACK-O-HIRE-2026 hackathon. Currently only `prototype.py` (synthetic data + basic PyOD) and a minimal `pyproject.toml` exist. We need to build the complete 4-stage pipeline backend (FastAPI), SQLite persistence, LLM integration (Cerebras via LiteLLM), and a minimal Next.js frontend with real-time agent activity streaming.

**No shortcuts** — every feature from CLAUDE.md is implemented.

---

## Phase 0: Foundation Setup

### 0.1 Update `pyproject.toml`
Add all required dependencies: `fastapi`, `uvicorn[standard]`, `pydantic-settings`, `litellm`, `langgraph`, `langchain-core`, `langchain-community`, `sse-starlette`, `tsfresh`, `sqlalchemy`, `aiosqlite`, `httpx`, `pyyaml`, `python-dotenv`, `networkx`, `mitre-mcp`

> `mitre-mcp` (PyPI: [mitre-mcp](https://pypi.org/project/mitre-mcp/), GitHub: [Montimage/mitre-mcp](https://github.com/montimage/mitre-mcp)) provides MCP tools for querying MITRE ATT&CK knowledge base. It bundles `mitreattack-python` which we use for in-process technique/tactic/mitigation lookups. We also run it as an HTTP MCP server for richer queries.

### 0.2 Create `.env`
```
CEREBRAS_API_KEY=<user provides>
LITELLM_MODEL=cerebras/zai-glm-4.7
DATABASE_URL=sqlite+aiosqlite:///./cribeyes.db
LOG_LEVEL=INFO
MITRE_MCP_URL=http://localhost:8001/mcp
```

### 0.3 Create `.gitignore`
Add `.env`, `*.db`, `backend/data/`, `__pycache__/`, `.venv/`, `node_modules/`, `.next/`

### 0.4 Create directory structure
All `__init__.py` files for: `backend/app/`, `backend/app/db/`, `backend/app/ingest/`, `backend/app/detection/`, `backend/app/correlation/`, `backend/app/classification/`, `backend/app/response/`, `backend/app/api/`

### 0.5 Download Splunk attack_data subset
Create `backend/scripts/download_data.py` — downloads 3 technique folders via `media.githubusercontent.com` (bypasses Git LFS):
- **T1059.001/malicious_cmd_line_samples** — Sysmon XML (Execution phase)
- **T1110.001/rdp_brute_sysmon** — Sysmon XML (Credential Access)
- **T1071.001/http_user_agents** — Suricata NDJSON, 4 files (C2 phase)

Each folder: 1 YAML metadata file + 1-4 `.log` files. Total ~6 log files.

### 0.6 Run `uv sync` to install all deps

---

## Phase 1: Database Layer

### `backend/app/config.py`
- Pydantic v2 `BaseSettings` with `SettingsConfigDict(env_file=".env")`
- Fields: `litellm_model`, `cerebras_api_key`, `database_url`, `window_minutes`, `contamination`, `fidelity_threshold`, `n_estimators`, `max_playbook_revisions`, `schema_sample_lines`, `log_level`, `data_dir`, `mitre_mcp_url` (default `http://localhost:8001/mcp`)

### `backend/app/db/models.py`
SQLAlchemy 2.x `DeclarativeBase` ORM models:
- **Event** — Stage 1 output. All ECS fields as columns (`event_id`, `timestamp`, `event_kind`, `event_category`, `event_action`, `event_severity`, `source_ip`, `destination_ip`, `user_name`, `host_name`, `process_name`, `network_bytes`, `raw`, `sourcetype`, `labels` JSON, `ingestion_batch_id`). Indexed on `timestamp`, `user_name`, `host_name`.
- **AnomalyWindow** — Stage 2 output. `window_id`, `window_start/end`, `anomaly_score`, `fidelity_score`, `event_count`, `entities` JSON (users/ips/hosts lists), `features` JSON, `is_anomaly`, `sourcetypes` JSON.
- **Incident** — Stage 3 output. `incident_id`, `window_ids` JSON, `entity_overlap` JSON, `temporal_score`, `entity_score`, `kill_chain_score`, `composite_score`, `mitre_techniques` JSON, `mitre_tactic`, `kill_chain_phase`, `severity`, `attack_mitigations` JSON, `d3fend_coverage` JSON (ATT&CK↔D3FEND mapping from Step 4).
- **Playbook** — Stage 4 output. `incident_id`, `content` (markdown), `revision`, `grounding_notes`, `accepted`, `event_citations` JSON.

### `backend/app/db/store.py`
- `init_db(url)` — create async engine + session factory
- `create_tables()` — `Base.metadata.create_all`
- `get_session()` — async context manager yielding `AsyncSession`
- Batch insert helpers for each model

**Verify**: Run standalone script to create DB, check tables exist.

---

## Phase 2: Stage 1 — Ingestion & Normalization

### `backend/app/ingest/parsers.py`
Two deterministic parsers (no LLM needed per line):
- `parse_xmlwineventlog_line(raw)` — XML parse via `xml.etree.ElementTree`, extract `System/EventID`, `System/TimeCreated/@SystemTime`, `System/Computer`, all `EventData/Data[@Name]` fields. Handle namespace `http://schemas.microsoft.com/win/2004/08/events/event`.
- `parse_suricata_line(raw)` — `json.loads()` each NDJSON line.

### `backend/app/ingest/normalizer.py`
1. `parse_yaml_metadata(path)` — Parse YAML (check for `datasets` key = Format A, fall back to `dataset` = Format B). Extract `sourcetype`, `source`, file `path` per dataset entry.
2. `infer_schema_via_llm(sourcetype, sample_lines)` — **One-shot LiteLLM call** per unique sourcetype. Samples N lines, asks LLM to return JSON field mapping to ECS. Cached in `_schema_cache` dict (schema-once pattern from CLAUDE.md).
3. `normalize_to_ecs(raw_fields, schema, raw_line, sourcetype)` — Apply cached mapping. Handles: timestamp parsing (multiple formats), Sysmon EventID → ECS action/category mapping (e.g., EventID 1 → `process_start`/`process`, 4625 → `login_failure`/`authentication`), severity derivation.
4. `ingest_directory(data_dir, batch_id)` — Walk directory, find YAMLs, parse metadata, for each log file: read lines → get/infer schema → parse → normalize → batch insert into `events` table.

**Key Sysmon EventID map**: 1=process_start, 3=network_connection, 7=image_loaded, 11=file_created, 4624=login_success, 4625=login_failure, 4688=process_start.

**Verify**: Ingest all 6 log files, query `SELECT sourcetype, COUNT(*) FROM events GROUP BY sourcetype`.

---

## Phase 3: Stage 2 — Feature Extraction + Anomaly Detection

### `backend/app/detection/features.py`
1. `load_events_as_dataframe()` — Query all events from DB into pandas DataFrame.
2. `bucket_into_windows(df, window_minutes)` — Reuse prototype pattern: `df["timestamp"].dt.floor(f"{window_minutes}min")`, factorize to integer window IDs.
3. `prepare_tsfresh_dataframe(df)` — Reshape to tsfresh long format: columns `[id, time, event_severity, network_bytes, source_port, destination_port]`. `time` = seconds offset within window.
4. `extract_window_metadata(df)` — Per-window aggregation: `window_start/end`, `event_count`, `users` list, `ips` list, `hosts` list, `auth_failure_ratio` (reused from prototype).
5. `run_feature_extraction()` — Full pipeline: load → bucket → tsfresh `extract_features()` with `EfficientFCParameters` → `fillna(0)` → return feature matrix + window metadata.

**tsfresh note**: Run with `n_jobs=1` inside async context (avoid fork conflicts). Use `run_in_executor` to avoid blocking event loop.

### `backend/app/detection/anomaly.py`
1. `run_isolation_forest(feature_matrix, contamination, n_estimators)` — Reuse from prototype: `IForest(contamination, random_state=42, n_estimators=200)`. Returns predictions, scores, threshold.
2. `detect_and_store_anomalies(feature_matrix, window_meta)` — Run IForest, normalize scores to [0,1] for fidelity, store all windows to `anomaly_windows` table, return list of window_ids passing fidelity threshold.

### `backend/app/detection/fidelity.py`
- `compute_fidelity_score()` — Multi-factor: 60% normalized PyOD score + 20% event count (log scale) + 20% auth failure ratio boost. Reuses metrics pattern from prototype.

**Verify**: Run feature extraction + anomaly detection, check `anomaly_windows` table has rows with `is_anomaly=1`.

---

## Phase 4: Stage 3 — Correlation + Classification

### `backend/app/correlation/scorer.py`
- `KILL_CHAIN_RANK` dict — 14 phases from CLAUDE.md with ordinal ranks 1-14.
- `temporal_proximity_score(window_a, window_b, max_gap_minutes=60)` — Decays linearly with time gap, 0 if gap > max.
- `entity_overlap_score(entities_a, entities_b)` — Jaccard similarity averaged across users/ips/hosts entity sets.
- `kill_chain_coherence_score(phases)` — `sum(I(R(e_{i+1}) >= R(e_i))) / Total Transitions` — exactly as specified in CLAUDE.md.
- `composite_score(temporal, entity, coherence, weights=(0.4, 0.4, 0.2))` — Weighted sum.

### `backend/app/correlation/cluster.py`
1. `build_inverted_index(windows)` — `{entity_type:value → [window_ids]}` for fast candidate pair lookup.
2. `get_candidate_pairs(windows, inverted_index)` — Generate pairs sharing at least one entity (avoids O(n^2) exhaustive search).
3. `infer_kill_chain_phase(window)` — Heuristic: map sourcetype + event categories to kill chain phase.
4. `correlate_and_cluster(min_composite_score=0.3)` — Load anomaly windows → build inverted index → temporal pruning → score pairs → Union-Find connected components → create `Incident` records in DB.

### `backend/app/correlation/graph.py`
- `EntityRelationGraph` class using NetworkX — nodes are typed entities (user/ip/host), edges are co-occurrences within incident windows.
- `build_from_incidents()` — Populate graph from incident + window data.
- `get_entity_risk_score()` — Degree centrality as risk proxy.
- `to_dict()` — Serialize for JSON/API.

### `backend/app/classification/mitre.py` — **ATT&CK + D3FEND Workflow**

Implements the 4-step ATT&CK → D3FEND workflow using **mitre-mcp** (ATT&CK knowledge base) + **D3FEND public API** (defensive countermeasures):

#### Data Sources
- **mitre-mcp** (HTTP server on port 8001): ATT&CK techniques, tactics, groups, mitigations
- **D3FEND API** (`https://d3fend.mitre.org/api/`): Defensive techniques, ATT&CK↔D3FEND mappings

#### Step 1: Identify ATT&CK techniques relevant to detected threats
- **`MitreAttackClient` class** — Wraps HTTP calls to mitre-mcp:
  - `get_all_techniques(domain="enterprise-attack")` → `get_techniques` tool
  - `get_technique_details(technique_id)` → `get_technique_by_id` tool
  - `get_tactics()` → `get_tactics` tool
  - `get_mitigations()` → `get_mitigations` tool
  - `get_techniques_by_tactic(tactic)` → `get_techniques_by_tactic` tool
  - Results cached in-memory after first fetch.
- **`classify_incident(incident, raw_events_sample)`**:
  - LLM call via LiteLLM — given incident metadata + sample raw events + full technique list from mitre-mcp, LLM identifies matching ATT&CK technique IDs.
  - Enrich each technique ID via `get_technique_by_id` for full description + tactic + kill chain phase.

#### Step 2: Fetch ATT&CK Mitigations to triage control areas
- **`get_attack_mitigations(technique_ids)`** — For each classified technique, call mitre-mcp `get_mitigations` to retrieve ATT&CK Mitigations (e.g., M1036 Account Use Policies, M1032 Multi-factor Authentication).
- Shortlists the most relevant control areas for the incident.

#### Step 3: Map to D3FEND defensive capabilities (with fallback)
- **`D3FendClient` class** — Wraps calls to D3FEND public REST API:
  - `get_d3fend_for_attack(technique_id)` → `GET https://d3fend.mitre.org/api/offensive-technique/attack/{technique_id}.json` — returns D3FEND defensive techniques that counter the ATT&CK technique (e.g., T1059.001 → D3-PSA Process Spawn Analysis, D3-SBV Script Block Validation)
  - `get_d3fend_technique(d3fend_id)` → `GET https://d3fend.mitre.org/api/technique/d3f:{d3fend_id}.json` — full D3FEND technique details
  - `get_all_d3fend_tactics()` → `GET https://d3fend.mitre.org/api/tactic/all.json` — D3FEND tactical categories (Model, Harden, Detect, Isolate, Deceive, Evict, Restore)
- **Fallback logic**: If the D3FEND API returns no countermeasures for a given ATT&CK technique ID (not all techniques have D3FEND mappings), fall back to using the **ATT&CK Mitigations** from Step 2 directly. The playbook will reference ATT&CK Mitigations (e.g., "M1042 Disable or Remove Feature") instead of D3FEND capabilities for those techniques.
- Express controls as D3FEND capabilities where available; use ATT&CK Mitigation IDs where D3FEND coverage doesn't exist.

#### Step 4: Build D3FEND ↔ ATT&CK coverage mapping
- **`build_coverage_map(incident)`** — Produces a structured mapping:
  ```
  {
    "attack_techniques": [
      {
        "id": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution",
        "attack_mitigations": ["M1042 Disable or Remove Feature", "M1049 Antivirus"],
        "d3fend_countermeasures": [
          {"id": "D3-PSA", "name": "Process Spawn Analysis", "tactic": "Detect"},
          {"id": "D3-EAL", "name": "Execution Allow Listing", "tactic": "Harden"}
        ],
        "has_d3fend": true
      },
      {
        "id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "attack_mitigations": ["M1036 Account Use Policies", "M1032 Multi-factor Auth"],
        "d3fend_countermeasures": [],
        "has_d3fend": false,
        "fallback_note": "No D3FEND mapping — using ATT&CK Mitigations directly"
      }
    ],
    "d3fend_coverage": {
      "Detect": ["D3-PSA", "D3-FAPA"],
      "Harden": ["D3-EAL"],
      "Isolate": []
    },
    "attack_only_mitigations": ["M1036", "M1032"]
  }
  ```
- This mapping is stored on the Incident record and passed to the playbook generation stage.

#### Integration Functions
- `classify_all_incidents()` — Runs all 4 steps for every unclassified incident, updates DB.
- `get_enriched_mitigations(incident)` — Returns the full ATT&CK Mitigations + D3FEND capabilities for Stage 4 playbook consumption.

#### mitre-mcp Startup
Add to `backend/app/main.py` lifespan — start `mitre-mcp --http --port 8001` as subprocess, healthcheck loop, kill on shutdown.

**Verify**: After classification, check `incidents` table has `mitre_techniques` populated. Verify D3FEND mappings by checking that each technique has `d3fend_countermeasures` in the coverage map.

---

## Phase 5: Stage 4 — LangGraph Playbook Generation

### `backend/app/response/prompts.py`
- `RESPONSE_AGENT_SYSTEM` — System prompt for Response Agent: generate step-by-step playbook using the **ATT&CK↔D3FEND coverage map** (injected into prompt). Each remediation step must reference a specific D3FEND capability (e.g., "D3-PSA Process Spawn Analysis") and cite the ATT&CK technique it counters. Format: `[STEP N] D3FEND: {capability} — Action description — Evidence: event_id`.
- `GROUNDING_CRITIC_SYSTEM` — System prompt for Grounding Critic: validate that (a) every claim is grounded in actual evidence events, (b) every recommended D3FEND capability actually maps to the identified ATT&CK techniques (check against the coverage map), (c) no hallucinated techniques or mitigations. Return `{accepted: bool, issues: [...], revision_notes: str}`.

### `backend/app/response/agents.py`
LangGraph `StateGraph` with cyclic pattern:
- **PlaybookState** TypedDict: `incident_id`, `incident_summary`, `evidence`, `mitre_techniques`, `entities`, `playbook_draft`, `grounding_notes`, `revision_count`, `accepted`, `messages`.
- **response_agent_node** — Calls LiteLLM with incident context. First pass = generate, subsequent passes = revise based on critic notes.
- **grounding_critic_node** — Calls LiteLLM to validate playbook against evidence. Parses JSON response for accepted/issues/revision_notes.
- **should_revise** — Conditional edge: if accepted or revision_count >= max_revisions → END, else → response_agent (creates cycle).
- `build_playbook_graph()` — `START → response_agent → grounding_critic → conditional(revise|END)`.

### `backend/app/response/playbook.py`
- `format_incident_for_llm(incident)` — Load windows + sample events, format as text strings. **Also fetches MITRE mitigations** from mitre-mcp via `classification/mitre.py:get_mitigations_for_incident()` and includes them in the LLM context so the Response Agent can reference real mitigations.
- `generate_playbook_for_incident(incident_id)` — Run LangGraph `ainvoke`, extract citations, store `Playbook` to DB.

**Verify**: Generate playbook for one incident, check `playbooks` table has content and accepted=True.

---

## Phase 6: FastAPI API + SSE Streaming

### `backend/app/api/schemas.py`
Pydantic models: `PipelineEvent`, `IngestResponse`, `IncidentOut`, `PlaybookOut`, `PipelineRunResponse`.

### `backend/app/api/routes.py`
- `GET /health` — Health check.
- `POST /pipeline/run` — Triggers full pipeline in background `asyncio.Task`. Creates `asyncio.Queue` per run_id for SSE events. Returns `{run_id, status}`.
- `GET /pipeline/{run_id}/stream` — SSE endpoint via `sse-starlette.EventSourceResponse`. Reads from run's queue, yields events as named SSE events (`start`, `progress`, `complete`, `error`, `pipeline_complete`). Keepalive pings every 30s.
- `GET /incidents` — List all incidents.
- `GET /incidents/{incident_id}/playbook` — Get latest playbook for incident.
- `_run_pipeline_task(run_id)` — Internal: orchestrates all 4 stages sequentially, emitting `PipelineEvent` to SSE queue at each stage transition.

### `backend/app/main.py`
- FastAPI app with `lifespan` handler: init DB, create tables, configure LiteLLM, **start mitre-mcp HTTP server** as subprocess (`mitre-mcp --http --port 8001`), wait for it to be ready, kill on shutdown.
- CORS middleware for `http://localhost:3000`.
- Mount router at `/api/v1`.

**Verify**: `uv run uvicorn backend.app.main:app --reload`, test `curl /api/v1/health`, trigger pipeline via POST, connect to SSE stream.

---

## Phase 7: Next.js Frontend (Minimal)

### Setup
- `frontend/package.json` — Next.js 15, React 19, TailwindCSS 3.4, TypeScript 5.
- `frontend/tsconfig.json`, `next.config.js`, `tailwind.config.js`, `postcss.config.js`

### `frontend/src/types/index.ts`
TypeScript types matching backend schemas: `PipelineEvent`, `Incident`, `Playbook`, `PipelineStatus`.

### `frontend/src/lib/api.ts`
- `triggerPipeline()` — POST to `/api/v1/pipeline/run`.
- `streamPipelineEvents(runId, onEvent, onComplete, onError)` — Native `EventSource` SSE client. Listens for named events. Returns cleanup function.
- `fetchIncidents()`, `fetchPlaybook(incidentId)` — REST GET calls.

### Components
- **`stream/ActivityFeed.tsx`** — Scrolling list of pipeline events. Color-coded stage badges (ingestion=blue, detection=amber, correlation=orange, classification=purple, playbook=green). Auto-scrolls to bottom.
- **`stream/StageProgress.tsx`** — Horizontal 4-stage progress bar with status indicators (pending/active/complete).
- **`playbook/PlaybookView.tsx`** — Renders playbook markdown. Shows incident header (severity badge, MITRE techniques, entities), grounding status, event citations.
- **`playbook/IncidentCard.tsx`** — Compact card: severity badge, MITRE technique pills, entity summary, composite score bar.

### `frontend/src/app/page.tsx` (Single Page)
3-panel layout:
- **Left**: Stage progress + incident list + "Run Pipeline" button
- **Center**: Activity feed (real-time SSE events)
- **Right**: Playbook viewer (when incident selected)

Flow: Click "Run Pipeline" → POST trigger → SSE stream populates activity feed → on complete, fetch incidents → click incident → load playbook.

### `frontend/src/app/layout.tsx`
Root layout with TailwindCSS globals, dark theme, monospace feel.

---

## Build Order (Sequential Dependencies)

```
1. Phase 0: pyproject.toml → uv sync → .env → .gitignore → dirs → download data
2. Phase 1: config.py → db/models.py → db/store.py
3. Phase 2: ingest/parsers.py → ingest/normalizer.py → VERIFY Stage 1
4. Phase 3: detection/fidelity.py → detection/features.py → detection/anomaly.py → VERIFY Stage 2
5. Phase 4: correlation/scorer.py → correlation/cluster.py → correlation/graph.py → classification/mitre.py → VERIFY Stage 3
6. Phase 5: response/prompts.py → response/agents.py → response/playbook.py → VERIFY Stage 4
7. Phase 6: api/schemas.py → api/routes.py → main.py → VERIFY full API
8. Phase 7: Frontend setup → types → api client → components → page → VERIFY end-to-end
```

---

## Verification Plan

| Stage | How to Verify | Expected |
|-------|--------------|----------|
| Data download | Check file sizes > 1KB | 6 log files + 3 YAML files |
| Stage 1 | `SELECT sourcetype, COUNT(*) FROM events GROUP BY sourcetype` | 2+ sourcetypes, hundreds of events |
| Stage 2 | `SELECT COUNT(*) FROM anomaly_windows WHERE is_anomaly = 1` | Multiple anomaly windows |
| Stage 3 | `SELECT * FROM incidents` | 1+ incident clusters with MITRE techniques |
| Stage 4 | `SELECT content FROM playbooks LIMIT 1` | Markdown playbook with steps + citations |
| API | `curl POST /api/v1/pipeline/run` then `curl -N GET /stream` | SSE events flow |
| Frontend | `npm run dev`, open localhost:3000, click Run Pipeline | Events stream live, playbook renders |

---

## Files to Create (37 total)

**Backend (27 files)**:
- `backend/app/__init__.py`, `backend/app/config.py`, `backend/app/main.py`
- `backend/app/db/__init__.py`, `backend/app/db/models.py`, `backend/app/db/store.py`
- `backend/app/ingest/__init__.py`, `backend/app/ingest/parsers.py`, `backend/app/ingest/normalizer.py`
- `backend/app/detection/__init__.py`, `backend/app/detection/features.py`, `backend/app/detection/anomaly.py`, `backend/app/detection/fidelity.py`
- `backend/app/correlation/__init__.py`, `backend/app/correlation/scorer.py`, `backend/app/correlation/cluster.py`, `backend/app/correlation/graph.py`
- `backend/app/classification/__init__.py`, `backend/app/classification/mitre.py`
- `backend/app/response/__init__.py`, `backend/app/response/prompts.py`, `backend/app/response/agents.py`, `backend/app/response/playbook.py`
- `backend/app/api/__init__.py`, `backend/app/api/schemas.py`, `backend/app/api/routes.py`
- `backend/scripts/download_data.py`

**Frontend (10 files)**:
- `frontend/package.json`, `frontend/tsconfig.json`, `frontend/next.config.js`, `frontend/tailwind.config.js`, `frontend/postcss.config.js`
- `frontend/src/types/index.ts`, `frontend/src/lib/api.ts`
- `frontend/src/components/stream/ActivityFeed.tsx`, `frontend/src/components/stream/StageProgress.tsx`
- `frontend/src/components/playbook/PlaybookView.tsx`, `frontend/src/components/playbook/IncidentCard.tsx`
- `frontend/src/app/layout.tsx`, `frontend/src/app/page.tsx`

**Root**: `.env`, `.gitignore`, updated `pyproject.toml`
