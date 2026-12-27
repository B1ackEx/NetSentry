from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..listing import get_or_404, paginate
from ..models import Scan, ScanStatus, utc_now
from ..schemas import ScanCreate, ScanRead, ScanStatusUpdate
from ..services import create_scan

router = APIRouter(prefix="/scans", tags=["Scans"])

TRANSITIONS = {
    ScanStatus.queued: {ScanStatus.running, ScanStatus.failed},
    ScanStatus.running: {ScanStatus.completed, ScanStatus.failed},
}


@router.post("", response_model=ScanRead, status_code=201)
def register_scan(data: ScanCreate, db: Session = Depends(get_db)):
    return create_scan(db, data)


@router.get("", response_model=list[ScanRead])
def list_scans(
    response: Response,
    asset_id: int | None = None,
    status: ScanStatus | None = None,
    order: Literal["asc", "desc"] = "desc",
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = select(Scan)
    if asset_id is not None:
        statement = statement.where(Scan.asset_id == asset_id)
    if status is not None:
        statement = statement.where(Scan.status == status)
    return paginate(db, response, statement, Scan.id, order, offset, limit)


@router.get("/{scan_id}", response_model=ScanRead)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    return get_or_404(db, Scan, scan_id)


@router.patch("/{scan_id}/status", response_model=ScanRead)
def update_scan_status(scan_id: int, data: ScanStatusUpdate,
                       db: Session = Depends(get_db)):
    scan = get_or_404(db, Scan, scan_id)
    if data.status not in TRANSITIONS.get(scan.status, set()):
        raise HTTPException(
            409, f"Cannot change {scan.status.value} to {data.status.value}.")
    scan.status = data.status
    if data.status in (ScanStatus.completed, ScanStatus.failed):
        scan.completed_at = utc_now()
    db.commit()
    db.refresh(scan)
    return scan
