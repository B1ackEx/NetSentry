import json
import re

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from ..ai import ask_ai
from ..database import get_db
from ..report import build_report
from .insights import facts, hostnames, overview

router = APIRouter(prefix="/reports", tags=["Reports"])


@router.get("/pdf")
def pdf_report(ai: bool = False, db: Session = Depends(get_db)):
    data = facts(db)
    text, source = overview(data), "Generated from stored records."
    if ai:
        written, reason = ask_ai(
            "Write an executive summary under 150 words, without a title. "
            "Do not add versions or settings that a description does not give.\n"
            + json.dumps(data), hostnames(db))
        if written:
            text = re.sub(r"[*`#]", "", written)
            source = "AI-written from the records below. Verify before use."
        else:
            source = f"Generated from stored records. {reason}"
    return Response(
        build_report(db, text, source), media_type="application/pdf",
        headers={"Content-Disposition":
                 'attachment; filename="netsentry-report.pdf"'})
