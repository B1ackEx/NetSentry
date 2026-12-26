
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Scan
from ..schemas import ScanCreate, ScanRead
from ..services import create_scan


router = APIRouter(prefix="/scans", tags=["Scans"])


@router.post("", response_model=ScanRead, status_code=201)
def register_scan(
    data: ScanCreate,
    db: Session = Depends(get_db)
):
    return create_scan(db, data)


@router.get("", response_model=list[ScanRead])
def list_scans(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = (
        select(Scan)
        .order_by(Scan.id.desc())
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(statement).all()
