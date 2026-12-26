
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Asset, Finding, FindingStatus, Scan, Severity


router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"]
)


@router.get("/summary")
def dashboard_summary(
    db: Session = Depends(get_db)
):
    total_assets = db.scalar(
        select(func.count()).select_from(Asset)
    ) or 0

    total_scans = db.scalar(
        select(func.count()).select_from(Scan)
    ) or 0

    total_findings = db.scalar(
        select(func.count()).select_from(Finding)
    ) or 0

    open_findings = db.scalar(
        select(func.count())
        .select_from(Finding)
        .where(Finding.status == FindingStatus.open)
    ) or 0

    severity_rows = db.execute(
        select(Finding.severity, func.count())
        .group_by(Finding.severity)
    ).all()

    severity_counts = {
        severity.value: count
        for severity, count in severity_rows
    }

    for severity in Severity:
        severity_counts.setdefault(severity.value, 0)

    return {
        "total_assets": total_assets,
        "total_scans": total_scans,
        "total_findings": total_findings,
        "open_findings": open_findings,
        "severity_breakdown": severity_counts
    }
