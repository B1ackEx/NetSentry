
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


# Simple heuristic for ordering assets, not a CVSS or industry score
WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}


@router.get("/risk")
def asset_risk(db: Session = Depends(get_db)):
    rows = db.execute(
        select(Asset.id, Asset.ip_address, Finding.severity, func.count())
        .join(Finding, Finding.asset_id == Asset.id)
        .where(Finding.status == FindingStatus.open,
               Finding.verification != "potential")
        .group_by(Asset.id, Asset.ip_address, Finding.severity)
    ).all()

    assets = {}
    for asset_id, ip, severity, count in rows:
        item = assets.setdefault(asset_id, {
            "asset_id": asset_id, "ip_address": ip,
            "open_findings": 0, "score": 0})
        item["open_findings"] += count
        item["score"] += WEIGHTS[severity.value] * count

    return sorted(assets.values(), key=lambda a: a["score"], reverse=True)[:10]
