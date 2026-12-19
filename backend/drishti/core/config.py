import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[3]

_LOCAL_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "drishti-api", "testserver"})
_LOCAL_DEPLOYMENT_MODES = frozenset({"local_dev", "local", "dev", "development", "lab", "test"})


def _env_str(name: str, default: str) -> str:
    return os.getenv(name, default)


def _env_path(name: str, default: Path) -> Path:
    return Path(os.getenv(name, str(default)))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_csv(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _load_scope_secret() -> str:
    """Loads SCOPE_SECRET from env or optional mounted secret file (SCOPE_SECRET_FILE)."""
    direct = os.getenv("SCOPE_SECRET", "")
    if direct:
        return direct
    secret_file = os.getenv("SCOPE_SECRET_FILE", "").strip()
    if secret_file:
        p = Path(secret_file)
        if p.exists() and p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return ""


def _extract_host(entry: str) -> str:
    raw = entry.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        return (urlsplit(raw).hostname or "").strip().lower().rstrip(".")
    parsed = urlsplit(f"//{raw}")
    return (parsed.hostname or raw).strip().lower().rstrip(".")


def is_remote_deployment(
    deployment_mode: str,
    cors_origins: tuple[str, ...],
    trusted_hosts: tuple[str, ...],
) -> bool:
    """Returns True when deployment_mode, CORS origins, or TrustedHosts indicate remote/shared exposure."""
    if (deployment_mode or "local_dev").strip().lower() not in _LOCAL_DEPLOYMENT_MODES:
        return True
    for origin in cors_origins or ():
        host = _extract_host(origin)
        if host and host not in _LOCAL_HOSTNAMES:
            return True
    for th in trusted_hosts or ():
        host = _extract_host(th)
        if host and host not in _LOCAL_HOSTNAMES:
            return True
    return False


def _default_auth_enabled() -> bool:
    explicit = os.getenv("DRISHTI_AUTH_ENABLED")
    if explicit is not None:
        return explicit.strip().lower() in {"1", "true", "yes", "on"}
    deployment_mode = _env_str("DRISHTI_ENV", "local_dev")
    cors_origins = _env_csv("DRISHTI_CORS_ORIGINS", ("http://localhost:5173", "http://127.0.0.1:5173"))
    trusted_hosts = _env_csv("DRISHTI_TRUSTED_HOSTS", ("localhost", "127.0.0.1", "drishti-api", "testserver"))
    if is_remote_deployment(deployment_mode, cors_origins, trusted_hosts):
        return True
    if os.getenv("DRISHTI_API_KEYS", "").strip() and "PYTEST_CURRENT_TEST" not in os.environ:
        return True
    return False


@dataclass
class Settings:
    db_url: str = field(
        default_factory=lambda: _env_str("DRISHTI_DB_URL", f"sqlite:///{REPO_ROOT / 'data' / 'drishti.db'}")
    )
    scope_file: Path = field(
        default_factory=lambda: _env_path("DRISHTI_SCOPE_FILE", REPO_ROOT / "scope.yaml")
    )
    scope_secret: str = field(
        default_factory=_load_scope_secret,
        repr=False,
    )
    lab_dir: Path = field(
        default_factory=lambda: _env_path("DRISHTI_LAB_DIR", REPO_ROOT / "lab")
    )
    cache_dir: Path = field(
        default_factory=lambda: _env_path("DRISHTI_CACHE_DIR", REPO_ROOT / "data" / "cache")
    )
    dns_server: str = field(
        default_factory=lambda: _env_str("DRISHTI_DNS_SERVER", "172.28.0.2")
    )
    deployment_mode: str = field(
        default_factory=lambda: _env_str("DRISHTI_ENV", "local_dev")
    )
    llm_provider: str = field(
        default_factory=lambda: _env_str("LLM_PROVIDER", "none")
    )
    llm_base_url: str = field(
        default_factory=lambda: _env_str("OPENAI_COMPAT_BASE_URL", "http://host.docker.internal:11434/v1")
    )
    llm_api_key: str = field(
        default_factory=lambda: _env_str("OPENAI_COMPAT_API_KEY", "ollama"),
        repr=False,
    )
    llm_model: str = field(
        default_factory=lambda: _env_str("OPENAI_COMPAT_MODEL", "qwen2.5:3b")
    )
    llm_allowed_hosts: tuple[str, ...] = field(
        default_factory=lambda: _env_csv("LLM_ALLOWED_HOSTS", ("localhost", "127.0.0.1", "host.docker.internal"))
    )
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _env_csv("DRISHTI_CORS_ORIGINS", ("http://localhost:5173", "http://127.0.0.1:5173"))
    )
    trusted_hosts: tuple[str, ...] = field(
        default_factory=lambda: _env_csv("DRISHTI_TRUSTED_HOSTS", ("localhost", "127.0.0.1", "drishti-api", "testserver"))
    )
    auth_enabled: bool = field(default_factory=_default_auth_enabled)
    api_keys_raw: str = field(
        default_factory=lambda: _env_str("DRISHTI_API_KEYS", ""),
        repr=False,
    )
    scan_timeout_sec: int = field(
        default_factory=lambda: _env_int("DRISHTI_SCAN_TIMEOUT_SEC", 600, minimum=5)
    )
    scan_lease_ttl_sec: int = field(
        default_factory=lambda: _env_int("DRISHTI_SCAN_LEASE_TTL_SEC", 900, minimum=10)
    )
    scheduler_enabled: bool = field(
        default_factory=lambda: _env_bool("DRISHTI_SCHEDULER_ENABLED", False)
    )
    scheduler_poll_sec: int = field(
        default_factory=lambda: _env_int("DRISHTI_SCHEDULER_POLL_SEC", 30, minimum=1)
    )
    scheduler_lease_ttl_sec: int = field(
        default_factory=lambda: _env_int("DRISHTI_SCHEDULER_LEASE_TTL_SEC", 90, minimum=5)
    )
    threat_intel_enabled_sources: tuple[str, ...] = field(
        default_factory=lambda: _env_csv(
            "DRISHTI_TI_ENABLED_SOURCES",
            ("offline_fixture", "cisa_kev_fixture"),
        )
    )
    threat_intel_live_enabled: bool = field(
        default_factory=lambda: _env_bool("DRISHTI_TI_LIVE_ENABLED", False)
    )
    threat_intel_sync_interval_minutes: int = field(
        default_factory=lambda: _env_int("DRISHTI_TI_SYNC_INTERVAL_MINUTES", 360, minimum=15)
    )
    threat_intel_timeout_sec: int = field(
        default_factory=lambda: _env_int("DRISHTI_TI_TIMEOUT_SEC", 10, minimum=2)
    )
    threat_intel_max_response_bytes: int = field(
        default_factory=lambda: _env_int("DRISHTI_TI_MAX_RESPONSE_BYTES", 2_000_000, minimum=10_000)
    )
    threat_intel_stale_hours: int = field(
        default_factory=lambda: _env_int("DRISHTI_TI_STALE_HOURS", 48, minimum=1)
    )
    log_level: str = field(
        default_factory=lambda: _env_str("DRISHTI_LOG_LEVEL", "INFO")
    )
    user_agent: str = "Drishti-EASM/1.0 (+authorised-passive-assessment)"

    @property
    def is_remote(self) -> bool:
        return is_remote_deployment(self.deployment_mode, self.cors_origins, self.trusted_hosts)

    @property
    def effective_auth_enabled(self) -> bool:
        """Remote/non-local deployments always fail closed with authentication enforced."""
        return bool(self.auth_enabled or self.is_remote)


def get_settings() -> Settings:
    return Settings()
