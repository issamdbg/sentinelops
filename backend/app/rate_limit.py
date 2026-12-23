"""Sliding-window rate limiting backed by Redis sorted sets, with an in-memory fallback.

Keys are fixed-window buckets implemented as sorted sets of request timestamps, which gives
an exact sliding window (no burst at window boundaries). If Redis is unreachable the limiter
degrades to a process-local store so a cache outage does not take the API down.
"""

from __future__ import annotations

import math
import time
import uuid
from collections import deque
from dataclasses import dataclass

from redis import asyncio as aioredis
from redis.exceptions import RedisError


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    remaining: int
    retry_after: int


class RateLimiter:
    def __init__(self, redis_url: str) -> None:
        self.redis_url = redis_url
        self._redis: aioredis.Redis | None = None
        if redis_url and redis_url not in {"memory://", "memory"}:
            self._redis = aioredis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
        self._memory: dict[str, deque[float]] = {}
        self._redis_down_until = 0.0

    # ------------------------------------------------------------------ helpers

    def _prune(self, key: str, now: float, window_seconds: int) -> deque[float]:
        bucket = self._memory.get(key)
        if bucket is None:
            bucket = deque()
            self._memory[key] = bucket
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            self._memory.pop(key, None)
            bucket = deque()
            self._memory[key] = bucket
        return bucket

    def _redis_available(self, now: float) -> bool:
        return self._redis is not None and now >= self._redis_down_until

    async def _redis_record(self, key: str, now: float, window_seconds: int) -> int | None:
        if not self._redis_available(now):
            return None
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(key, 0, now - window_seconds)
                pipe.zadd(key, {f"{now:.6f}:{uuid.uuid4().hex}": now})
                pipe.zcard(key)
                pipe.expire(key, window_seconds + 1)
                results = await pipe.execute()
            return int(results[2])
        except (RedisError, OSError):
            self._redis_down_until = now + 30.0
            return None

    async def _redis_count(self, key: str, now: float, window_seconds: int) -> int | None:
        if not self._redis_available(now):
            return None
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.zremrangebyscore(key, 0, now - window_seconds)
                pipe.zcard(key)
                results = await pipe.execute()
            return int(results[1])
        except (RedisError, OSError):
            self._redis_down_until = now + 30.0
            return None

    # -------------------------------------------------------------------- public

    async def record(self, key: str, window_seconds: int) -> int:
        """Record one hit in the sliding window and return the new count."""
        now = time.time()
        redis_count = await self._redis_record(key, now, window_seconds)
        if redis_count is not None:
            return redis_count
        bucket = self._prune(key, now, window_seconds)
        bucket.append(now)
        return len(bucket)

    async def count(self, key: str, window_seconds: int) -> int:
        """Return how many hits are currently inside the sliding window."""
        now = time.time()
        redis_count = await self._redis_count(key, now, window_seconds)
        if redis_count is not None:
            return redis_count
        bucket = self._prune(key, now, window_seconds)
        return len(bucket)

    async def hit(self, key: str, limit: int, window_seconds: int) -> RateDecision:
        """Record a hit and report whether it is within ``limit``."""
        now = time.time()
        count = await self.record(key, window_seconds)
        if count > limit:
            wait = window_seconds
            if not self._redis_available(now):
                bucket = self._memory.get(key)
                if bucket:
                    oldest = bucket[0]
                    wait = max(1, int(math.ceil(oldest + window_seconds - now)))
            return RateDecision(allowed=False, remaining=0, retry_after=int(wait))
        return RateDecision(allowed=True, remaining=max(0, limit - count), retry_after=0)

    async def clear(self) -> None:
        """Clear state (used by tests)."""
        self._memory.clear()
        if self._redis is not None:
            try:
                await self._redis.flushdb()
            except (RedisError, OSError):
                pass

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except (RedisError, OSError):  # pragma: no cover
                pass
