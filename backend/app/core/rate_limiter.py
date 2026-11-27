import time
from typing import Dict, Tuple
from fastapi import Request, HTTPException, status

class InMemoryRateLimiter:
    """
    Lightweight, sliding-window rate limiter for sensitive endpoints.
    Tracks client IP or user identity to restrict request frequency.
    """
    def __init__(self):
        # Maps key -> list of timestamps
        self.requests: Dict[str, list[float]] = {}

    def is_rate_limited(self, key: str, max_requests: int, window_seconds: int) -> Tuple[bool, int]:
        """
        Returns (is_limited, retry_after_seconds).
        """
        now = time.time()
        window_start = now - window_seconds

        # Filter out timestamps older than the window
        timestamps = [ts for ts in self.requests.get(key, []) if ts > window_start]

        if len(timestamps) >= max_requests:
            oldest = timestamps[0]
            retry_after = int(oldest + window_seconds - now) + 1
            self.requests[key] = timestamps
            return True, max(1, retry_after)

        timestamps.append(now)
        self.requests[key] = timestamps
        return False, 0

# Global process-local limiter instance
rate_limiter = InMemoryRateLimiter()

def check_rate_limit(request: Request, scope: str, max_requests: int, window_seconds: int):
    """
    FastAPI dependency-compatible check for endpoint rate limiting.
    Uses Client IP + scope identifier.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"
    key = f"{scope}:{client_ip}"

    is_limited, retry_after = rate_limiter.is_rate_limited(key, max_requests, window_seconds)
    if is_limited:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for {scope}. Please retry after {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)}
        )
