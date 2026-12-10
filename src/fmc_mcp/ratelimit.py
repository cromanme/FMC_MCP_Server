"""Client-side rate limiting and backoff helpers.

FMC 7.x allows 120 requests per minute per user and at most 10 simultaneous
connections per source IP. The token bucket keeps us under the first limit and
a semaphore (in the client) under the second; 429 handling is the backstop.
"""

from __future__ import annotations

import asyncio
import email.utils
import random
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone

Clock = Callable[[], float]
Sleep = Callable[[float], Awaitable[None]]


class TokenBucket:
    """Async token bucket: ``rate_per_minute`` sustained, ``burst`` capacity."""

    def __init__(
        self,
        rate_per_minute: int,
        burst: int | None = None,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if rate_per_minute <= 0:
            raise ValueError("rate_per_minute must be positive")
        self.rate = rate_per_minute / 60.0  # tokens per second
        self.capacity = float(burst if burst is not None else max(1, min(10, rate_per_minute)))
        self._tokens = self.capacity
        self._clock = clock
        self._sleep = sleep
        self._last = clock()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.capacity, self._tokens + (now - self._last) * self.rate)
        self._last = now

    async def acquire(self) -> float:
        """Take one token, waiting if needed. Returns seconds waited."""
        waited = 0.0
        async with self._lock:  # FIFO-ish fairness: one waiter refills at a time
            while True:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return waited
                delay = (1.0 - self._tokens) / self.rate
                await self._sleep(delay)
                waited += delay


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date)."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        dt = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    current = now if now is not None else datetime.now(timezone.utc).timestamp()
    return max(0.0, dt.timestamp() - current)


def backoff_delay(attempt: int, *, base: float = 2.0, cap: float = 30.0, retry_after: float | None = None) -> float:
    """Exponential backoff with jitter, or the server's Retry-After, capped."""
    if retry_after is not None:
        return min(cap, retry_after)
    return min(cap, base * (2**attempt) * (0.5 + random.random() / 2))
