"""Sliding-window rate limiter. Uses Redis when available (shared across workers/pods), else memory."""

from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict, deque
from typing import Optional

logger = logging.getLogger(__name__)


class RateLimiter:
    def __init__(self, redis_client=None):
        self.redis = redis_client
        self._local: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        """Record one hit. Returns (allowed, remaining)."""
        if limit <= 0:
            return True, -1
        if self.redis is not None:
            try:
                return self._hit_redis(key, limit, window_seconds)
            except Exception as e:  # degrade to local limiter rather than fail open globally
                logger.warning(f"Redis rate limiter unavailable, using local window: {e}")
        return self._hit_local(key, limit, window_seconds)

    def _hit_local(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._local[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False, 0
            q.append(now)
            return True, limit - len(q)

    def _hit_redis(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        now = time.time()
        rkey = f"rl:{key}"
        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(rkey, 0, now - window)
        pipe.zcard(rkey)
        _, count = pipe.execute()
        if count >= limit:
            return False, 0
        pipe = self.redis.pipeline()
        pipe.zadd(rkey, {f"{now}:{id(pipe)}": now})
        pipe.expire(rkey, window + 1)
        pipe.execute()
        return True, limit - count - 1


_limiter: Optional[RateLimiter] = None


def get_rate_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = RateLimiter()
    return _limiter


def set_rate_limiter(limiter: RateLimiter) -> None:
    global _limiter
    _limiter = limiter
