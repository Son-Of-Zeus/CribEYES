# CRIBEyes - Cyber Incident Response in Banking

> Barclays HACK-O-HIRE-2026 | Team Pizza Index | SSN College of Engineering

CRIBEyes is an autonomous cyber incident response tool that ingests security telemetry from Splunk datasets, detects anomalies, correlates them into attack clusters, classifies threats using MITRE ATT&CK, and generates step-by-step response playbooks via local LLMs.

**This is a Proof of Concept** - we use the [splunk/attack_data](https://github.com/splunk/attack_data) repository as our dataset and demonstrate the full pipeline end-to-end with a minimal agent visualization frontend.

## Quick Start

### Prerequisites

- Python 3.11+
- Node.js 18+ (for frontend)
- [uv](https://github.com/astral-sh/uv) - Python package manager
- [Ollama](https://ollama.com) - For local LLM inference (optional, can use remote APIs)

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd cribeyes
   ```

2. **Set up environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your preferred configuration
   ```

3. **Install and start the Backend**
   ```bash
   cd backend
   uv sync
   uv run uvicorn app.main:app --reload
   ```

4. **Install and start the Frontend** (in a new terminal)
   ```bash
   cd frontend
   npm install
   npm run dev
   ```

5. **Access the application**
   - Frontend: http://localhost:3000
   - Backend API: http://localhost:8000
   - API Docs: http://localhost:8000/docs

## Project Structure

```
/
├── backend/                 # FastAPI backend
│   ├── app/
│   │   ├── main.py         # FastAPI entry point
│   │   ├── ingest/         # Log ingestion & normalization
│   │   ├── detection/      # Anomaly detection (PyOD)
│   │   ├── correlation/    # Attack correlation & clustering
│   │   ├── classification/ # MITRE ATT&CK mapping
│   │   ├── response/       # LLM playbook generation
│   │   └── db/            # SQLite database models
│   └── data/              # Splunk attack_data logs
├── frontend/               # Next.js frontend
│   └── src/
│       ├── app/           # Next.js app router
│       ├── components/    # React components
│       └── lib/          # API client
├── CLAUDE.md             # Detailed project documentation
└── prototype.py          # Original experimental code
```

## Architecture Overview

The system processes security logs through a 4-stage pipeline:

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
- Parses raw security logs (Windows Event Logs, Sysmon, etc.)
- Uses LLM-assisted schema inference for one-time parsing setup
- Normalizes to ECS (Elastic Common Schema) format
- Stores in SQLite database

### Stage 2: Feature Extraction + Anomaly Detection
- Aggregates events into configurable time windows
- Extracts statistical features using tsfresh
- Runs PyOD models (Isolation Forest, ECOD, LOF)
- Applies fidelity scoring to filter high-confidence anomalies

### Stage 3: Anomaly Correlation + Attack Classification
- Builds inverted index on shared entities (users, IPs, hosts)
- Multi-dimensional scoring: temporal proximity + entity overlap + kill chain coherence
- Clusters anomalies into incidents
- Maps to MITRE ATT&CK techniques

### Stage 4: Response Playbook Generation
- Response Agent generates playbook using MITRE D3FEND
- Grounding Critic validates against actual evidence
- Produces step-by-step response with event citations

## Configuration

Create a `.env` file in the project root:

```env
# LLM Configuration
LITELLM_MODEL=ollama/llama3.1:8b    # or gpt-4o, anthropic/claude-3-haiku, etc.
OLLAMA_BASE_URL=http://localhost:11434

# Database
DATABASE_URL=sqlite:///./cribeyes.db

# Logging
LOG_LEVEL=INFO
```

### LLM Options

Using **Ollama** (local):
```bash
# Install Ollama and pull a model
ollama pull llama3.1:8b
# Set in .env: LITELLM_MODEL=ollama/llama3.1:8b
```

Using **OpenAI**:
```env
LITELLM_MODEL=gpt-4o
OPENAI_API_KEY=sk-...
```

Using **Anthropic**:
```env
LITELLM_MODEL=anthropic/claude-3-haiku
ANTHROPIC_API_KEY=sk-ant-...
```

## Data Setup

The system uses the [splunk/attack_data](https://github.com/splunk/attack_data) repository:

```bash
# Download attack data to backend/data/
cd backend
git clone https://github.com/splunk/attack_data.git data/attack_data

# The data includes:
# - Raw .log files (Windows Event Logs, Sysmon, CrowdStrike, etc.)
# - YAML metadata with sourcetype information
# - Organized by MITRE ATT&CK technique IDs
```

**Note:** Log files are stored via Git LFS. Make sure you have Git LFS installed before cloning.

## Development

### Backend Development

```bash
cd backend
uv sync                    # Install dependencies
uv run pytest             # Run tests
uv run ruff check .       # Lint code
uv run uvicorn app.main:app --reload  # Start dev server
```

### Frontend Development

```bash
cd frontend
npm install               # Install dependencies
npm run dev              # Start dev server
npm run build            # Build for production
npm run lint             # Run ESLint
```

## API Endpoints

Once the backend is running, visit http://localhost:8000/docs for interactive API documentation.

Key endpoints:
- `POST /api/v1/ingest` - Ingest log files
- `POST /api/v1/detect` - Run anomaly detection
- `POST /api/v1/correlate` - Correlate anomalies into incidents
- `POST /api/v1/classify` - Classify attacks (MITRE ATT&CK)
- `POST /api/v1/playbook` - Generate response playbook
- `GET /api/v1/stream` - Stream pipeline progress (SSE)

## Tech Stack

### Backend
- **FastAPI** - REST API framework
- **LiteLLM** - Model-agnostic LLM interface
- **LangGraph** - Agent orchestration
- **PyOD** - Anomaly detection (Isolation Forest, ECOD, LOF)
- **tsfresh** - Time-series feature extraction
- **SQLite** - Event storage (PoC)

### Frontend
- **Next.js 15** - React framework
- **TailwindCSS** - Styling
- **SSE** - Real-time pipeline updates

### LLM
- Local: Ollama (llama3.1, mistral, etc.)
- Remote: OpenAI, Anthropic, or any OpenAI-compatible API

## What This Demo Includes

✅ Ingest raw logs from Splunk attack_data  
✅ Parse and normalize to ECS format  
✅ Feature extraction and anomaly detection  
✅ Anomaly correlation into incident clusters  
✅ Independent MITRE ATT&CK classification  
✅ LLM-generated response playbooks  
✅ Real-time agent activity streaming  

## What's Not Included (Future Scope)

❌ Live Splunk API integration (uses static files)  
❌ Production-grade database (SQLite only)  
❌ Complex dashboards or graph editors  
❌ Autonomous playbook execution  
❌ Cross-incident pattern memory  

## License

This project was developed for Barclays HACK-O-HIRE-2026.

## Team

**Team Pizza Index** - SSN College of Engineering
# CribEYES
