import hashlib
import json
import logging
from urllib.parse import urlsplit
from sqlalchemy.orm import Session
from drishti.core.config import Settings
from drishti.core.models import LlmCache
from drishti.core.scope_guard import OutOfScopeError, ScopeGuard
from drishti.core.scoped_http import scoped_request

logger = logging.getLogger(__name__)


class LlmGateway:
    """Offline-first, SQLite-cached LLM gateway with deterministic fallback.
    Deterministic engines always make the core verdict; LLM only enriches prose/preconditions.
    """

    def __init__(self, db: Session, settings: Settings, guard: ScopeGuard | None = None):
        self.db = db
        self.settings = settings
        self.guard = guard

    def _hash_prompt(self, system: str, user: str) -> str:
        return hashlib.sha256(f"{system}\n---\n{user}".encode("utf-8")).hexdigest()

    def _is_llm_host_allowed(self, url: str) -> bool:
        host = (urlsplit(url).hostname or "").strip().lower().rstrip(".")
        allowed = {h.strip().lower().rstrip(".") for h in (self.settings.llm_allowed_hosts or ())}
        return bool(host and host in allowed)

    def llm_json(self, system: str, user: str, fallback: dict) -> tuple[dict, bool]:
        key = self._hash_prompt(system, user)
        cached = self.db.get(LlmCache, key)
        if cached:
            return cached.response, (cached.provider != "fallback")

        if self.settings.llm_provider == "openai_compat":
            if self.guard is None:
                raise RuntimeError("ScopeGuard is required for configured LLM requests.")
            url = self.settings.llm_base_url.rstrip("/") + "/chat/completions"
            if not self._is_llm_host_allowed(url):
                logger.warning("Blocked LLM request to host outside LLM_ALLOWED_HOSTS: %s", urlsplit(url).hostname)
                raise OutOfScopeError(
                    f"LLM endpoint host '{urlsplit(url).hostname}' is not permitted by LLM_ALLOWED_HOSTS."
                )
            try:
                headers = {"Authorization": f"Bearer {self.settings.llm_api_key}"}
                payload = {
                    "model": self.settings.llm_model,
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": user},
                    ],
                }
                resp = scoped_request(
                    self.guard, "llm_completion", url, technique="passive",
                    method="POST", headers=headers, json_body=payload, timeout=12.0,
                )
                if resp.status_code < 200 or resp.status_code >= 300:
                    resp.raise_for_status()
                content = resp.json()["choices"][0]["message"]["content"]
                parsed = json.loads(content)
                if isinstance(parsed, dict):
                    self.db.merge(LlmCache(prompt_hash=key, response=parsed, provider="openai_compat"))
                    self.db.commit()
                    return parsed, True
            except OutOfScopeError:
                raise
            except Exception as exc:
                logger.warning("LLM completion fell back to deterministic output (%s)", type(exc).__name__)

        # Deterministic fallback (also cached for zero-latency offline demos)
        self.db.merge(LlmCache(prompt_hash=key, response=fallback, provider="fallback"))
        self.db.commit()
        return fallback, False
