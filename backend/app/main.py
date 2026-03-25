"""FastAPI application entry point for CRIBEyes."""

import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Configure logging first
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

# Add project root to path for imports
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from backend.app.config import settings
from backend.app.db.store import init_db, create_tables
from backend.app.api.routes import router as api_router

# Global state for subprocess management
_mitre_mcp_process: asyncio.subprocess.Process | None = None


def _get_mitre_mcp_path() -> str:
    """Get the path to the mitre-mcp binary."""
    # Check if we're in a uv/venv virtual environment
    venv_path = Path(sys.prefix)
    mitre_mcp_path = venv_path / "bin" / "mitre-mcp"
    
    if mitre_mcp_path.exists():
        return str(mitre_mcp_path)
    
    # Fallback: try to find it in PATH
    return "mitre-mcp"


async def start_mitre_mcp_server() -> asyncio.subprocess.Process | None:
    """Start the mitre-mcp HTTP server as a subprocess."""
    try:
        logger.info("Starting mitre-mcp HTTP server...")
        
        # Get the correct path to mitre-mcp binary
        mitre_mcp_cmd = _get_mitre_mcp_path()
        logger.info(f"Using mitre-mcp at: {mitre_mcp_cmd}")
        
        # Verify the binary exists
        if not Path(mitre_mcp_cmd).exists() and mitre_mcp_cmd == "mitre-mcp":
            logger.warning("mitre-mcp binary not found. Install with: uv add mitre-mcp")
            return None
        
        # Set up environment with venv paths
        env = os.environ.copy()
        venv_path = Path(sys.prefix)
        venv_bin = str(venv_path / "bin")
        
        # Prepend venv bin to PATH so mitre-mcp can find its dependencies
        if "PATH" in env:
            env["PATH"] = f"{venv_bin}:{env['PATH']}"
        else:
            env["PATH"] = venv_bin
        
        # Start mitre-mcp in HTTP mode
        process = await asyncio.create_subprocess_exec(
            mitre_mcp_cmd,
            "--http",
            "--port", "8001",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        
        # Wait a moment for server to start
        await asyncio.sleep(2)
        
        # Check if process is still running
        if process.returncode is not None:
            logger.error(f"mitre-mcp process exited with code {process.returncode}")
            return None
        
        logger.info(f"mitre-mcp server started on port 8001 (PID: {process.pid})")
        return process
        
    except FileNotFoundError:
        logger.warning("mitre-mcp command not found. ATT&CK lookups will use fallback data.")
        return None
    except Exception as e:
        logger.warning(f"Failed to start mitre-mcp server: {e}")
        return None


async def stop_mitre_mcp_server(process: asyncio.subprocess.Process | None) -> None:
    """Stop the mitre-mcp HTTP server."""
    if process is None:
        return
    
    try:
        logger.info("Stopping mitre-mcp server...")
        process.terminate()
        
        # Wait for graceful shutdown
        try:
            await asyncio.wait_for(process.wait(), timeout=5.0)
        except asyncio.TimeoutError:
            logger.warning("mitre-mcp did not terminate gracefully, killing...")
            process.kill()
            await process.wait()
        
        logger.info("mitre-mcp server stopped")
        
    except Exception as e:
        logger.warning(f"Error stopping mitre-mcp server: {e}")


async def healthcheck_mitre_mcp(max_retries: int = 10, delay: float = 1.0) -> bool:
    """Wait for mitre-mcp to be ready.

    The mitre-mcp server uses FastMCP's streamable HTTP transport, which
    does not expose a /health endpoint. Instead, we probe the MCP endpoint
    directly — any HTTP response (200, 405, etc.) means the server is alive.
    Only connection errors indicate it's down.
    """
    import httpx

    for i in range(max_retries):
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(settings.mitre_mcp_url)
                # Any HTTP response means the server is up and listening
                logger.info("mitre-mcp healthcheck passed (status %d)", response.status_code)
                return True
        except (httpx.ConnectError, httpx.ConnectTimeout):
            pass
        except Exception as e:
            logger.debug("mitre-mcp healthcheck attempt %d error: %s", i + 1, e)

        if i < max_retries - 1:
            await asyncio.sleep(delay)

    logger.warning("mitre-mcp healthcheck failed after retries")
    return False


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan handler - startup and shutdown."""
    global _mitre_mcp_process
    
    # Startup
    logger.info("=" * 60)
    logger.info("CRIBEyes starting up...")
    logger.info("=" * 60)
    
    # Initialize database
    logger.info(f"Initializing database: {settings.database_url}")
    init_db(settings.database_url)
    await create_tables()
    logger.info("Database initialized successfully")
    
    # Start mitre-mcp HTTP server as subprocess (per Plan.md Phase 4)
    logger.info("Checking for existing mitre-mcp server...")
    healthy = await healthcheck_mitre_mcp(max_retries=2, delay=0.5)
    if healthy:
        logger.info("Found existing mitre-mcp server, skipping subprocess launch")
    else:
        logger.info("No existing mitre-mcp server, attempting to start subprocess...")
        _mitre_mcp_process = await start_mitre_mcp_server()
        if _mitre_mcp_process:
            healthy = await healthcheck_mitre_mcp(max_retries=10, delay=1.0)
            if not healthy:
                logger.warning("mitre-mcp started but healthcheck failed — ATT&CK lookups may use fallback data")
        else:
            logger.warning("Could not start mitre-mcp — ATT&CK lookups will use fallback data")

    # Configure LiteLLM
    logger.info(f"Configuring LiteLLM with model: {settings.litellm_model}")
    if settings.cerebras_api_key:
        os.environ["CEREBRAS_API_KEY"] = settings.cerebras_api_key
        logger.info("Cerebras API key configured")

    logger.info("CRIBEyes startup complete")

    yield

    # Shutdown
    logger.info("CRIBEyes shutting down...")

    # Stop mitre-mcp subprocess if we started it
    await stop_mitre_mcp_server(_mitre_mcp_process)

    logger.info("CRIBEyes shutdown complete")


# Create FastAPI app
app = FastAPI(
    title="CRIBEyes API",
    description="Autonomous Cyber Incident Response System",
    version="0.1.0",
    lifespan=lifespan,
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["*"],
)

# Include API router
app.include_router(api_router, prefix="/api/v1")


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "name": "CRIBEyes API",
        "version": "0.1.0",
        "description": "Autonomous Cyber Incident Response System",
        "docs": "/docs",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "backend.app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
