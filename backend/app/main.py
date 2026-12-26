
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .config import settings
from .database import create_db_and_tables
from .routers import assets, dashboard, findings, scans


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_db_and_tables()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.api_version,
    description=(
        "Network asset inventory and security assessment API."
    ),
    lifespan=lifespan
)


@app.get("/api/v1/health", tags=["System"])
def health_check():
    return {
        "status": "online",
        "application": settings.app_name,
        "version": settings.api_version
    }


app.include_router(assets.router, prefix="/api/v1")
app.include_router(scans.router, prefix="/api/v1")
app.include_router(findings.router, prefix="/api/v1")
app.include_router(dashboard.router, prefix="/api/v1")
