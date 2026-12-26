
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Asset
from ..schemas import AssetCreate, AssetRead
from ..services import create_asset


router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post("", response_model=AssetRead, status_code=201)
def register_asset(
    data: AssetCreate,
    db: Session = Depends(get_db)
):
    return create_asset(db, data)


@router.get("", response_model=list[AssetRead])
def list_assets(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    statement = (
        select(Asset)
        .order_by(Asset.id.desc())
        .offset(offset)
        .limit(limit)
    )

    return db.scalars(statement).all()


@router.get("/{asset_id}", response_model=AssetRead)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db)
):
    asset = db.get(Asset, asset_id)

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found."
        )

    return asset
