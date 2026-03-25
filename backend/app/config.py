from pydantic_settings import BaseSettings, SettingsConfigDict
from pathlib import Path


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    litellm_model: str = "cerebras/gpt-oss-120b"
    cerebras_api_key: str = ""
    database_url: str = "sqlite+aiosqlite:///./cribeyes.db"
    window_minutes: int = 5
    contamination: float = 0.1
    fidelity_threshold: float = 0.25
    n_estimators: int = 200
    max_playbook_revisions: int = 3
    schema_sample_lines: int = 50
    log_level: str = "INFO"
    data_dir: Path = Path(__file__).resolve().parent.parent / "data" / "T1059.001"
    mitre_mcp_url: str = "http://localhost:8001/mcp"


settings = Settings()