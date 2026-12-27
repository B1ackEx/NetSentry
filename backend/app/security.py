import secrets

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


def require_key(request: Request, key: str | None = Security(api_key_header)):
    if not settings.api_key:
        raise HTTPException(503, "API key is not configured.")
    if matches(key, settings.api_key):
        return
    if matches(key, settings.viewer_key):
        if request.method in ("GET", "HEAD"):
            return
        raise HTTPException(403, "This key is read-only.")
    raise HTTPException(401, "Missing or invalid API key.")
