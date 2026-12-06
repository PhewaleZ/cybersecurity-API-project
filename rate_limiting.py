import asyncio
import time
from collections import deque

from fastapi import HTTPException, Request


class TokenBucket:

    def __init__(
        self,
        capacity: float = 5.0,
        refill_rate: float = 5.0,
        clock=time.monotonic,
    ):
        if capacity <= 0:
            raise ValueError("capacity must be greater than zero")
        if refill_rate < 0:
            raise ValueError("refill_rate cannot be negative")

        self.capacity = float(capacity)
        self.refill_rate = float(refill_rate)
        self._clock = clock
        self.tokens = self.capacity
        self.last_refill = self._clock()

    def refill(self) -> None:
        now = self._clock()
        elapsed = max(0.0, now - self.last_refill)
        self.tokens = min(
            self.capacity,
            self.tokens + elapsed * self.refill_rate,
        )
        self.last_refill = now

    def consume(self, tokens: float = 1.0) -> bool:
        if tokens <= 0:
            raise ValueError("tokens must be greater than zero")

        self.refill()
        if self.tokens < tokens:
            return False

        self.tokens -= tokens
        return True

    def allow_request(self, tokens: float = 1.0) -> bool:
        return self.consume(tokens)

    def retry_after(self, tokens: float = 1.0) -> float:
        self.refill()
        missing = max(0.0, tokens - self.tokens)
        if missing == 0:
            return 0.0
        if self.refill_rate == 0:
            return float("inf")
        return missing / self.refill_rate


class TokenBucketRateLimiter:

    def __init__(
        self,
        capacity: float = 5.0,
        refill_rate: float = 5.0,
        cleanup_after: int = 10_000,
    ):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.cleanup_after = cleanup_after
        self.buckets: dict[str, TokenBucket] = {}
        self._lock = asyncio.Lock()

    def _get_bucket(self, key: str) -> TokenBucket:
        bucket = self.buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(
                capacity=self.capacity,
                refill_rate=self.refill_rate,
            )
            self.buckets[key] = bucket
        return bucket

    async def is_allowed(self, key: str, tokens: float = 1.0) -> bool:
        async with self._lock:
            bucket = self._get_bucket(key)

            if len(self.buckets) > self.cleanup_after:
                cutoff = time.monotonic() - 3600
                stale_keys = deque(
                    bucket_key
                    for bucket_key, candidate in self.buckets.items()
                    if candidate.last_refill < cutoff
                )
                for stale_key in stale_keys:
                    del self.buckets[stale_key]
                bucket = self._get_bucket(key)

            return bucket.consume(tokens)

    async def get_status(self, key: str) -> tuple[float, float]:
        async with self._lock:
            bucket = self._get_bucket(key)
            return bucket.tokens, bucket.retry_after()


rate_limiter = TokenBucketRateLimiter(capacity=5.0, refill_rate=5.0)


def _client_key(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",", 1)[0].strip()

    if request.client is not None:
        return request.client.host

    return "unknown"


async def rate_limit(request: Request) -> None:
    key = _client_key(request)

    if not await rate_limiter.is_allowed(key):
        bucket = rate_limiter.buckets[key]
        retry_after = max(0.1, bucket.retry_after())
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Try again later.",
            headers={"Retry-After": str(int(retry_after + 0.999))},
        )


check_rate_limit = rate_limit
