import secrets
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from .config import settings

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def matches(given, expected):
    if not given or not expected:
        return False
    # Constant-time comparison avoids leaking the key through timing
    return secrets.compare_digest(
        given.encode(), expected.get_secret_value().encode())


FAILURES = defaultdict(deque)


def require_key(request: Request, key: str | None = Security(api_key_header)):
    if not settings.api_key:
        raise HTTPException(503, "API key is not configured.")
    client = request.client.host if request.client else "unknown"
    recent, now = FAILURES[client], time.monotonic()
    while recent and now - recent[0] > 60:
        recent.popleft()
    if len(recent) >= 10:
        raise HTTPException(429, "Too many wrong keys. Wait one minute.")
    if matches(key, settings.api_key):
        return
    if matches(key, settings.viewer_key):
        if request.method in ("GET", "HEAD"):
            return
        raise HTTPException(403, "This key is read-only.")
    if key:
        recent.append(now)
    raise HTTPException(401, "Missing or invalid API key.")
