"""Per-tool rate limit over a sliding minute. In-process: one count per server."""
from __future__ import annotations
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict

_calls: Dict[str, Deque[float]] = defaultdict(deque)
_lock = threading.Lock()


def allow_call(tool_name: str, limit_per_minute: int) -> bool:
    now = time.monotonic()
    with _lock:
        recent = _calls[tool_name]
        while recent and now - recent[0] >= 60:
            recent.popleft()
        if len(recent) >= limit_per_minute:
            return False
        recent.append(now)
        return True


def reset() -> None:
    with _lock:
        _calls.clear()
