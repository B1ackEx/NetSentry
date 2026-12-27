"""Deterministic, explainable risk scoring and scan comparison."""
from sqlalchemy import select

from .models import Asset, Finding, FindingStatus

SEVERITY_BASE = {"critical": 9, "high": 7, "medium": 5, "low": 3, "info": 1}
IMPORTANCE = {"low": 0.7, "medium": 1.0, "high": 1.2, "critical": 1.5}
CONFIDENCE = {"confirmed": 1.0, "unverified": 0.8, "potential": 0.5}


def score(finding, asset):
    base = (finding.cvss_score if finding.cvss_score is not None
            else SEVERITY_BASE[finding.severity.value])
    importance = IMPORTANCE[asset.criticality.value]
    confidence = CONFIDENCE[finding.verification]
    value = min(100, round(base * 10 * importance * confidence))
    reason = (f"base {base}/10 x asset importance {importance} "
              f"x evidence confidence {confidence}")
    return value, reason


def priorities(db, limit=10):
    rows = db.execute(
        select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.status == FindingStatus.open)).all()
    items = []
    for finding, asset in rows:
        value, reason = score(finding, asset)
        items.append({
            "finding_id": finding.id, "asset_id": asset.id,
            "title": finding.title, "cve_id": finding.cve_id,
            "severity": finding.severity.value,
            "verification": finding.verification,
            "priority_score": value, "reason": reason})
    items.sort(key=lambda i: i["priority_score"], reverse=True)
    return items[:limit]


def requested_ports(spec):
    ports = set()
    for part in spec.split(","):
        low, _, high = part.partition("-")
        if low:
            ports.update(range(int(low), int(high or low) + 1))
    return ports


def compare(old, new):
    # Only ports that BOTH scans checked can be compared honestly
    checked = (requested_ports(old["ports_requested"])
               & requested_ports(new["ports_requested"]))

    def snapshot(results):
        services = {s["port"]: f"{s.get('product')} {s.get('version')}"
                    for s in results.get("services", [])}
        return {p["port"]: (p.get("banner", ""), services.get(p["port"]))
                for p in results["open_ports"] if p["port"] in checked}

    before, after = snapshot(old), snapshot(new)
    changed = [
        port for port in sorted(before.keys() & after.keys())
        if any(a and b and a != b for a, b in zip(before[port], after[port]))]
    return {"ports_compared": len(checked),
            "newly_open": sorted(after.keys() - before.keys()),
            "no_longer_open": sorted(before.keys() - after.keys()),
            "service_changed": changed}
