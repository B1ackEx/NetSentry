
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Finding, FindingStatus, Severity
from ..schemas import FindingCreate, FindingRead
from ..services import create_finding


router = APIRouter(
    prefix="/findings",
    tags=["Findings"]
)


@router.post("", response_model=FindingRead, status_code=201)
def register_finding(
    data: FindingCreate,
    db: Session = Depends(get_db)
):
    return create_finding(db, data)


@router.get("", response_model=list[FindingRead])
def list_findings(
    severity: Severity | None = None,
    status: FindingStatus | None = None,
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = select(Finding)

    if severity is not None:
        statement = statement.where(
            Finding.severity == severity
        )

    if status is not None:
        statement = statement.where(
            Finding.status == status
        )

    statement = (
        statement
        .order_by(Finding.id.desc())
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(statement).all()
