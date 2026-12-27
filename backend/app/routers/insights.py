import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..ai import ask_ai
from ..analysis import compare, priorities
from ..config import settings
from ..database import get_db
from ..listing import get_or_404
from ..models import Asset, Finding, FindingStatus, Scan, ScanStatus

router = APIRouter(prefix="/insights", tags=["Insights"])
NOTICE = "AI-generated text can be wrong. Check it against the evidence."


class Question(BaseModel):
    question: str = Field(min_length=5, max_length=500)


def hostnames(db):
    return db.scalars(select(Asset.hostname)
                      .where(Asset.hostname.is_not(None))).all()


def reply(text, reason, template, evidence):
    if text:
        return {"source": "ai", "model": settings.ai_model, "text": text,
                "notice": NOTICE, "evidence": evidence}
    return {"source": "template", "text": template, "notice": reason,
            "evidence": evidence}


def facts(db):
    top = priorities(db, 5)
    for item in top:
        item["description"] = db.get(Finding, item["finding_id"]).description[:300]
    rows = db.execute(
        select(Finding.severity, Finding.verification, func.count())
        .where(Finding.status == FindingStatus.open)
        .group_by(Finding.severity, Finding.verification)).all()
    return {
        "assets": db.scalar(select(func.count()).select_from(Asset)),
        "open_findings": [
            {"severity": s.value, "verification": v, "count": n}
            for s, v, n in rows],
        "top_priorities": top}


def overview(data):
    total = sum(r["count"] for r in data["open_findings"])
    confirmed = sum(r["count"] for r in data["open_findings"]
                    if r["verification"] == "confirmed")
    lines = [f"{data['assets']} assets, {total} open findings, "
             f"{confirmed} confirmed."]
    lines += [f"- {p['title']} (priority {p['priority_score']}, "
              f"{p['verification']})" for p in data["top_priorities"][:5]]
    return "\n".join(lines)


@router.get("/priorities")
def get_priorities(db: Session = Depends(get_db)):
    return priorities(db)


@router.get("/compare")
def compare_scans(old: int, new: int, db: Session = Depends(get_db)):
    first, second = get_or_404(db, Scan, old), get_or_404(db, Scan, new)
    if first.asset_id != second.asset_id:
        raise HTTPException(400, "Scans must belong to the same asset.")
    for scan in (first, second):
        if scan.status != ScanStatus.completed or not scan.results:
            raise HTTPException(409, "Both scans need completed results.")
    return compare(first.results, second.results)


@router.post("/findings/{finding_id}/explain")
def explain(finding_id: int, refresh: bool = False,
            db: Session = Depends(get_db)):
    finding = get_or_404(db, Finding, finding_id)
    evidence = {
        "cve_id": finding.cve_id, "title": finding.title,
        "severity": finding.severity.value, "cvss": finding.cvss_score,
        "verification": finding.verification, "port": finding.port,
        "description": finding.description[:700],
        "remediation": finding.remediation,
        "references": finding.reference_urls}

    if finding.ai_explanation and not refresh:  # saves API quota
        return reply(finding.ai_explanation, None, "", evidence)

    text, reason = ask_ai(
        "Explain this finding, its possible impact, how to verify it and "
        "how to fix it.\n" + json.dumps(evidence), hostnames(db))
    if text:
        finding.ai_explanation = text
        db.commit()
    template = (
        f"{finding.title} ({finding.severity.value}, "
        f"{finding.verification}).\n{finding.description[:700]}\n"
        "Next steps: verify the installed version, read the vendor advisory, "
        "apply the vendor update, limit access to the service, then rescan.")
    return reply(text, reason, template, evidence)


@router.post("/summary")
def summary(db: Session = Depends(get_db)):
    data = facts(db)
    text, reason = ask_ai(
        "Write an executive summary of this security posture with the most "
        "useful next actions.\n" + json.dumps(data), hostnames(db))
    return reply(text, reason, overview(data), data)


@router.post("/ask")
def ask(body: Question, db: Session = Depends(get_db)):
    data = facts(db)
    text, reason = ask_ai(
        f"Question: {body.question}\nRecords (top items only):\n"
        f"{json.dumps(data)}", hostnames(db))
    return reply(text, reason, overview(data), data)
