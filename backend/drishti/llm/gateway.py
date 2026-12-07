import hashlib
import json
from sqlalchemy.orm import Session
import httpx
from drishti.core.config import Settings
from drishti.core.models import LlmCache


class LlmGateway:
    """Offline-first, SQLite-cached LLM gateway with deterministic fallback.
    Deterministic engines always make the core verdict; LLM only enriches prose/preconditions.
    """

    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    def _hash_prompt(self, system: str, user: str) -> str:
        return hashlib.sha256(f"{system}\n---\n{user}".encode("utf-8")).hexdigest()

    def llm_json(self, system: str, user: str, fallback: dict) -> tuple[dict, bool]:
        key = self._hash_prompt(system, user)
        cached = self.db.get(LlmCache, key)
        if cached:
            return cached.response, (cached.provider != "fallback")

        if self.settings.llm_provider == "openai_compat":
            try:
                url = self.settings.llm_base_url.rstrip("/") + "/chat/completions"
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
                with httpx.Client(timeout=12.0) as client:
                    resp = client.post(url, headers=headers, json=payload)
                    resp.raise_for_status()
                    content = resp.json()["choices"][0]["message"]["content"]
                    parsed = json.loads(content)
                    if isinstance(parsed, dict):
                        self.db.merge(LlmCache(prompt_hash=key, response=parsed, provider="openai_compat"))
                        self.db.commit()
                        return parsed, True
            except Exception:
                pass

        # Deterministic fallback (also cached for zero-latency offline demos)
        self.db.merge(LlmCache(prompt_hash=key, response=fallback, provider="fallback"))
        self.db.commit()
        return fallback, False
