from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..listing import get_or_404, paginate
from ..models import (Asset, AssetCategory, AssetStatus, Criticality,
                      Finding, Scan)
from ..schemas import AssetCreate, AssetRead, AssetUpdate
from ..services import create_asset

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post("", response_model=AssetRead, status_code=201)
def register_asset(data: AssetCreate, db: Session = Depends(get_db)):
    return create_asset(db, data)


@router.get("", response_model=list[AssetRead])
def list_assets(
    response: Response,
    q: str | None = Query(default=None, max_length=100),
    status: AssetStatus | None = None,
    category: AssetCategory | None = None,
    criticality: Criticality | None = None,
    sort: Literal["id", "ip_address", "hostname", "created_at"] = "id",
    order: Literal["asc", "desc"] = "desc",
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = select(Asset)
    for column, value in ((Asset.status, status), (Asset.category, category),
                          (Asset.criticality, criticality)):
        if value is not None:
            statement = statement.where(column == value)
    if q:
        statement = statement.where(or_(
            Asset.ip_address.icontains(q, autoescape=True),
            Asset.hostname.icontains(q, autoescape=True)))
    return paginate(db, response, statement, getattr(Asset, sort),
                    order, offset, limit)


@router.get("/{asset_id}", response_model=AssetRead)
def get_asset(asset_id: int, db: Session = Depends(get_db)):
    return get_or_404(db, Asset, asset_id)


@router.patch("/{asset_id}", response_model=AssetRead)
def update_asset(asset_id: int, data: AssetUpdate,
                 db: Session = Depends(get_db)):
    asset = get_or_404(db, Asset, asset_id)
    for name, value in data.model_dump(exclude_unset=True).items():
        setattr(asset, name, value)
    db.commit()
    db.refresh(asset)
    return asset


@router.delete("/{asset_id}", status_code=204)
def delete_asset(asset_id: int, db: Session = Depends(get_db)):
    asset = get_or_404(db, Asset, asset_id)
    for model in (Scan, Finding):
        if db.scalar(select(model.id).where(model.asset_id == asset_id)
                     .limit(1)):
            raise HTTPException(
                409, "Asset has history. Set its status to inactive instead.")
    db.delete(asset)
    db.commit()
