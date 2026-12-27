from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..database import get_db
from ..engine import EngineError, run_scan
from ..intel import IntelError, detect_services, search_cves
from ..listing import get_or_404, paginate
from ..models import Asset, AssetStatus, Finding, Scan, ScanStatus, ScanType, utc_now
from ..schemas import (AssetCreate, Discovery, ScanCreate, ScanRead,
                       ScanRun, ScanStatusUpdate)
from ..services import create_asset, create_scan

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


DISCOVERY_PORTS = "22,80,443,445,3389"
COMMON_PORTS = ("21,22,23,25,53,80,110,139,143,443,445,993,995,"
                "3306,3389,5432,8000,8080,8443")


@router.post("/discover")
def discover(data: Discovery, db: Session = Depends(get_db)):
    try:
        report = run_scan(data.cidr, DISCOVERY_PORTS)
    except EngineError as error:
        raise HTTPException(400, str(error))

    up = [host["ip"] for host in report["hosts"] if host["up"]]
    added = []
    for ip in up:
        if db.scalar(select(Asset.id).where(Asset.ip_address == ip)):
            continue
        try:
            create_asset(db, AssetCreate(ip_address=ip))
            added.append(ip)
        except (ValueError, HTTPException):
            pass  # for example loopback, which is not a valid asset
    return {"hosts_up": up, "added": added}


def perform_scan(bind, scan_id, ports):
    # Uses its own session because the request may already be finished
    with Session(bind) as db:
        scan = db.get(Scan, scan_id)
        asset = db.get(Asset, scan.asset_id)
        try:
            host = run_scan(
                asset.ip_address, ports,
                scan.scan_type == ScanType.service_detection)["hosts"][0]
            scan.results = {"ports_requested": ports, **host}
            scan.status = ScanStatus.completed
            if host["up"]:
                asset.status = AssetStatus.active
        except Exception as error:  # never leave a scan stuck as running
            scan.results = {"error": str(error)}
            scan.status = ScanStatus.failed
        scan.completed_at = utc_now()
        db.commit()


@router.post("/{scan_id}/run", response_model=ScanRead)
def run_queued_scan(scan_id: int, tasks: BackgroundTasks,
                    data: ScanRun | None = None, background: bool = False,
                    db: Session = Depends(get_db)):
    scan = get_or_404(db, Scan, scan_id)
    # Claim the scan in one statement so it cannot run twice
    claimed = db.execute(
        update(Scan)
        .where(Scan.id == scan_id, Scan.status == ScanStatus.queued)
        .values(status=ScanStatus.running)).rowcount
    db.commit()
    if not claimed:
        raise HTTPException(409, "Only queued scans can be run.")
    db.refresh(scan)

    default = (DISCOVERY_PORTS if scan.scan_type == ScanType.discovery
               else COMMON_PORTS)
    ports = data.ports if data and data.ports else default
    if background:
        tasks.add_task(perform_scan, db.get_bind(), scan_id, ports)
    else:
        perform_scan(db.get_bind(), scan_id, ports)
        db.refresh(scan)
    return scan


@router.post("/{scan_id}/analyze")
def analyze_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = get_or_404(db, Scan, scan_id)
    open_ports = (scan.results or {}).get("open_ports")
    if scan.status != ScanStatus.completed or not open_ports:
        raise HTTPException(409, "Needs a completed scan with open ports.")
    asset = db.get(Asset, scan.asset_id)
    try:
        services = detect_services(asset.ip_address,
                                   [p["port"] for p in open_ports])
    except IntelError as error:
        raise HTTPException(502, str(error))

    added, errors = 0, []
    for service in services:
        if not service["cpe"]:
            service["lookup"] = "skipped: no specific version detected"
            continue
        try:
            matches = search_cves(service["cpe"])
        except IntelError as error:
            errors.append({"port": service["port"], "error": str(error)})
            service["lookup"] = "failed"
            continue
        matches.sort(key=lambda m: m["cvss_score"] or 0, reverse=True)
        service["lookup"] = f"{len(matches)} matches, up to 50 saved"
        for match in matches[:50]:
            exists = db.scalar(select(Finding.id).where(
                Finding.asset_id == asset.id,
                Finding.cve_id == match["cve_id"],
                Finding.port == service["port"]))
            if exists:
                continue
            title = (f"{match['cve_id']} may affect "
                     f"{service['product']} {service['version']}")
            db.add(Finding(
                asset_id=asset.id, scan_id=scan.id, title=title[:200],
                port=service["port"], verification="potential",
                evidence=f"Nmap reported {service['cpe']} on port "
                         f"{service['port']}. Not confirmed.",
                **match))
            added += 1
    scan.results = {**scan.results, "services": services}
    db.commit()
    return {"services": services, "findings_added": added, "errors": errors}
