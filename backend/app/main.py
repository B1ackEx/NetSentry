
import json
import logging
import time

from fastapi import Depends, FastAPI, Request

from .config import settings
from .security import require_key
from .routers import assets, dashboard, findings, insights, reports, scans


app = FastAPI(
    title=settings.app_name,
    version=settings.api_version,
    description=(
        "Network asset inventory and security assessment API."
    )
)


logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("netsentry")
protected = [Depends(require_key)]


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        # Headers and query strings are left out so secrets are not logged
        logger.info(json.dumps({
            "method": request.method,
            "path": request.url.path,
            "status": status,
            "ms": round((time.perf_counter() - start) * 1000, 1),
        }))


from fastapi.middleware.trustedhost import TrustedHostMiddleware

CSP = ("default-src 'self'; script-src 'self'; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; "
       "object-src 'none'; frame-ancestors 'none'; base-uri 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    # The interactive API docs load scripts from a CDN
    if request.url.path not in ("/docs", "/redoc"):
        response.headers["Content-Security-Policy"] = CSP
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Rejects unexpected Host headers, which blocks DNS rebinding
app.add_middleware(TrustedHostMiddleware,
                   allowed_hosts=["127.0.0.1", "localhost", "testserver"])


@app.get("/api/v1/health", tags=["System"])
def health_check():
    return {
        "status": "online",
        "application": settings.app_name,
        "version": settings.api_version
    }


app.include_router(assets.router, prefix="/api/v1",
                   dependencies=protected)
app.include_router(scans.router, prefix="/api/v1",
                   dependencies=protected)
app.include_router(findings.router, prefix="/api/v1",
                   dependencies=protected)
app.include_router(dashboard.router, prefix="/api/v1",
                   dependencies=protected)
app.include_router(insights.router, prefix="/api/v1",
                   dependencies=protected)

app.include_router(reports.router, prefix="/api/v1",
                   dependencies=protected)

# Mounted last so that API routes take priority
from pathlib import Path

from fastapi.staticfiles import StaticFiles

app.mount("/", StaticFiles(
    directory=Path(__file__).resolve().parents[2] / "frontend", html=True))
