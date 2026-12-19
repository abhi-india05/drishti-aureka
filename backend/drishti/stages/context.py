import threading
from dataclasses import dataclass, field
from sqlalchemy.orm import Session
from drishti.core.config import Settings
from drishti.core.scope_guard import ScopeGuard
from drishti.llm.gateway import LlmGateway


@dataclass
class ScanContext:
    scan_id: int
    mode: str
    db: Session
    guard: ScopeGuard
    settings: Settings
    llm: LlmGateway
    fixture_extra_forgotten: bool = False
    worker_owner: str | None = None
    lease_ttl_sec: int = 900
    cancel_event: threading.Event | None = None
    deadline_monotonic: float | None = None
    stats: dict = field(default_factory=dict)
