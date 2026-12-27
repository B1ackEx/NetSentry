from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import case, or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..listing import get_or_404, paginate
from ..models import Finding, FindingStatus, Severity
from ..schemas import FindingCreate, FindingRead, FindingUpdate
from ..services import create_finding

router = APIRouter(prefix="/findings", tags=["Findings"])

SEVERITY_RANK = case(
    (Finding.severity == Severity.critical, 4),
    (Finding.severity == Severity.high, 3),
    (Finding.severity == Severity.medium, 2),
    (Finding.severity == Severity.low, 1),
    else_=0,
)


@router.post("", response_model=FindingRead, status_code=201)
def register_finding(data: FindingCreate, db: Session = Depends(get_db)):
    return create_finding(db, data)


@router.get("", response_model=list[FindingRead])
def list_findings(
    response: Response,
    q: str | None = Query(default=None, max_length=100),
    asset_id: int | None = None,
    severity: Severity | None = None,
    status: FindingStatus | None = None,
    verification: str | None = None,
    sort: Literal["id", "severity", "cvss_score"] = "id",
    order: Literal["asc", "desc"] = "desc",
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = select(Finding)
    for column, value in ((Finding.asset_id, asset_id),
                          (Finding.severity, severity),
                          (Finding.status, status),
                          (Finding.verification, verification)):
        if value is not None:
            statement = statement.where(column == value)
    if q:
        statement = statement.where(or_(
            Finding.title.icontains(q, autoescape=True),
            Finding.cve_id.icontains(q, autoescape=True)))
    column = SEVERITY_RANK if sort == "severity" else getattr(Finding, sort)
    return paginate(db, response, statement, column, order, offset, limit)


@router.get("/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    return get_or_404(db, Finding, finding_id)


@router.patch("/{finding_id}", response_model=FindingRead)
def update_finding(finding_id: int, data: FindingUpdate,
                   db: Session = Depends(get_db)):
    finding = get_or_404(db, Finding, finding_id)
    changes = data.model_dump(exclude_unset=True)
    note = changes.pop("verification_note", None)
    if changes.get("verification") == "confirmed" and not note:
        raise HTTPException(422, "Confirming needs a verification_note.")
    if note:
        finding.evidence = (
            f"{finding.evidence or ''}\nVerification: {note}".strip())
    finding.ai_explanation = None  # the old text may now be wrong
    for name, value in changes.items():
        setattr(finding, name, value)
    db.commit()
    db.refresh(finding)
    return finding
