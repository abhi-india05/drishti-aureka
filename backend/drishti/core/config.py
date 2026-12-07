import os
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass
class Settings:
    db_url: str = os.getenv("DRISHTI_DB_URL", f"sqlite:///{REPO_ROOT / 'data' / 'drishti.db'}")
    scope_file: Path = Path(os.getenv("DRISHTI_SCOPE_FILE", str(REPO_ROOT / "scope.yaml")))
    scope_secret: str = os.getenv("SCOPE_SECRET", "drishti-hackathon-dev-secret-change-me")
    lab_dir: Path = Path(os.getenv("DRISHTI_LAB_DIR", str(REPO_ROOT / "lab")))
    cache_dir: Path = Path(os.getenv("DRISHTI_CACHE_DIR", str(REPO_ROOT / "data" / "cache")))
    dns_server: str = os.getenv("DRISHTI_DNS_SERVER", "172.28.0.2")
    llm_provider: str = os.getenv("LLM_PROVIDER", "none")
    llm_base_url: str = os.getenv("OPENAI_COMPAT_BASE_URL", "http://host.docker.internal:11434/v1")
    llm_api_key: str = os.getenv("OPENAI_COMPAT_API_KEY", "ollama")
    llm_model: str = os.getenv("OPENAI_COMPAT_MODEL", "qwen2.5:3b")
    user_agent: str = "Drishti-EASM/1.0 (+authorised-passive-assessment)"


def get_settings() -> Settings:
    return Settings()
