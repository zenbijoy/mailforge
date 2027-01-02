"""In-process fixed-window rate limiter.

Honest scope: counters live in this process only. They reset on restart
and are NOT shared across workers/replicas, so with N workers the
effective limit is up to N times the configured value. That is still a
real brake on credential stuffing / token guessing from a single source
(the previous ``X-RateLimit-*`` headers were static decoration with no
enforcement at all). Move counters to Redis before running multiple
Core workers behind one public endpoint.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from fastapi import Request

from mailforge.errors import ProblemError

_MAX_KEYS = 50_000


@dataclass(frozen=True, slots=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_at: float  # epoch seconds when the current window ends
    retry_after: int  # seconds, 0 when allowed


class RateLimiter:
    """Thread-safe fixed-window counter keyed by an opaque string.

    Keys must never contain secrets: callers pass IPs, normalized emails,
    or hashes of session/API-key material.
    """

    def __init__(self, max_keys: int = _MAX_KEYS) -> None:
        self._max_keys = max_keys
        self._lock = threading.Lock()
        # key -> (window_start_epoch, count, window_seconds)
        self._windows: dict[str, tuple[float, int, float]] = {}

    def check(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float,
        now: float | None = None,
    ) -> RateDecision:
        ts = time.time() if now is None else now
        with self._lock:
            start, count, window = self._windows.get(key, (ts, 0, window_seconds))
            if ts - start >= window:
                start, count, window = ts, 0, window_seconds
            count += 1
            if key not in self._windows and len(self._windows) >= self._max_keys:
                self._prune_locked(ts)
            self._windows[key] = (start, count, window)
        reset_at = start + window
        allowed = count <= limit
        return RateDecision(
            allowed=allowed,
            limit=limit,
            remaining=max(0, limit - count),
            reset_at=reset_at,
            retry_after=0 if allowed else max(1, int(reset_at - ts + 0.999)),
        )

    def _prune_locked(self, ts: float) -> None:
        expired = [k for k, (s, _c, w) in self._windows.items() if ts - s >= w]
        for k in expired:
            del self._windows[k]
        # Still full of live windows: drop oldest-started entries so a
        # key-spray cannot grow memory without bound. Dropping a live
        # window only ever loosens that key's limit, never tightens it.
        while len(self._windows) >= self._max_keys:
            oldest = min(self._windows, key=lambda k: self._windows[k][0])
            del self._windows[oldest]


def get_rate_limiter(request: Request) -> RateLimiter:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        limiter = RateLimiter()
        request.app.state.rate_limiter = limiter
    return limiter


def enforce_rate_limit(
    request: Request,
    key: str,
    *,
    limit: int,
    window_seconds: float,
) -> RateDecision:
    """Consume one unit for ``key``; raise 429 problem+json when exceeded."""
    decision = get_rate_limiter(request).check(key, limit=limit, window_seconds=window_seconds)
    if not decision.allowed:
        raise ProblemError(
            status=429,
            title="Too Many Requests",
            detail="Rate limit exceeded. Try again later.",
            error_type="https://mailforge.dev/problems/rate-limited",
            headers={
                "Retry-After": str(decision.retry_after),
                "X-RateLimit-Limit": str(decision.limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(decision.reset_at)),
            },
        )
    return decision
