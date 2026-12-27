
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Asset, Finding, Scan
from .schemas import AssetCreate, FindingCreate, ScanCreate


def create_asset(db: Session, data: AssetCreate):
    existing = db.scalar(
        select(Asset).where(
            Asset.ip_address == data.ip_address
        )
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="This asset is already registered."
        )

    asset = Asset(**data.model_dump())

    db.add(asset)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="This asset is already registered."
        )
    db.refresh(asset)

    return asset


def create_scan(db: Session, data: ScanCreate):
    asset = db.get(Asset, data.asset_id)

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found."
        )

    scan = Scan(**data.model_dump())

    db.add(scan)
    db.commit()
    db.refresh(scan)

    return scan


def create_finding(db: Session, data: FindingCreate):
    asset = db.get(Asset, data.asset_id)

    if asset is None:
        raise HTTPException(
            status_code=404,
            detail="Asset not found."
        )

    if data.scan_id is not None:
        scan = db.get(Scan, data.scan_id)

        if scan is None:
            raise HTTPException(
                status_code=404,
                detail="Scan not found."
            )

        if scan.asset_id != data.asset_id:
            raise HTTPException(
                status_code=400,
                detail="The scan does not belong to this asset."
            )

    finding = Finding(**data.model_dump())

    db.add(finding)
    db.commit()
    db.refresh(finding)

    return finding
# Part of the NetSentry backend
