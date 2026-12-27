"""PDF report built only from stored records."""
from io import BytesIO
from xml.sax.saxutils import escape  # nosec B406

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)
from sqlalchemy import select

from .analysis import compare, score
from .models import (Asset, Finding, FindingStatus, Scan, ScanStatus,
                     Severity, utc_now)

NAVY = colors.HexColor("#121a2e")
STYLES = getSampleStyleSheet()
GUIDANCE = ("Verify the installed version, read the vendor advisory, apply "
            "the update, limit access to the service, then rescan.")


PLAIN = str.maketrans({
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2212": "-",
    "\u202f": " ", "\u2009": " ", "\u2265": ">=", "\u2264": "<="})


def para(text, style="BodyText"):
    text = str(text).translate(PLAIN)
    # Scan data is untrusted, so it is escaped before ReportLab reads it
    return Paragraph(escape(str(text)).replace("\n", "<br/>"), STYLES[style])


def table(head, rows, widths):
    if not rows:
        return para("No records.")
    data = [[para(c) for c in row] for row in [head, *rows]]
    result = Table(data, colWidths=widths, repeatRows=1)
    result.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe6ff")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c5cbe0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return result


def chart(counts):
    drawing = Drawing(480, 160)
    bars = VerticalBarChart()
    bars.x, bars.y, bars.width, bars.height = 30, 20, 430, 120
    bars.data = [counts]
    bars.categoryAxis.categoryNames = [s.value for s in Severity]
    bars.valueAxis.valueMin = 0
    bars.valueAxis.valueMax = max(counts + [1])
    bars.bars[0].fillColor = colors.HexColor("#4f74e3")
    drawing.add(bars)
    return drawing


def footer(canvas, doc):
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(NAVY)
    canvas.drawString(48, 28, "NetSentry - confidential security report")
    canvas.drawRightString(547, 28, f"Page {doc.page}")


def build_report(db, summary, summary_source):
    assets = db.scalars(select(Asset).order_by(Asset.ip_address)).all()
    by_id = {a.id: a for a in assets}
    findings = db.scalars(select(Finding).where(
        Finding.status == FindingStatus.open)).all()
    findings.sort(key=lambda f: score(f, by_id[f.asset_id])[0], reverse=True)
    scans = db.scalars(select(Scan).order_by(Scan.id.desc())).all()

    story = [para("NetSentry Security Assessment", "Title"),
             para(f"Generated {utc_now():%d %B %Y, %H:%M} UTC"),
             para("Executive summary", "Heading1"),
             para(summary), para(summary_source, "Italic"),
             para("Risk distribution (open findings)", "Heading1"),
             chart([sum(f.severity == s for f in findings)
                    for s in Severity]),
             para("Asset inventory", "Heading1"),
             table(["Address", "Name", "Importance", "Status"],
                   [[a.ip_address, a.hostname or "-", a.criticality.value,
                     a.status.value] for a in assets], [130, 180, 95, 94]),
             para("Open findings by priority", "Heading1"),
             table(["Score", "CVE / title", "Asset", "CVSS", "Evidence"],
                   [[score(f, by_id[f.asset_id])[0], f.cve_id or f.title,
                     by_id[f.asset_id].ip_address,
                     f.cvss_score if f.cvss_score is not None else "-",
                     f.verification] for f in findings],
                   [45, 185, 120, 45, 104])]

    story.append(para("Technical details (top 15)", "Heading1"))
    for f in findings[:15]:
        story += [para(f.title, "Heading2"),
                  para(f"Severity {f.severity.value}, {f.verification}, "
                       f"port {f.port or '-'}"),
                  para(f.description[:900]),
                  para("Remediation: " + (f.remediation or GUIDANCE))]
        story += [para(url) for url in (f.reference_urls or [])[:3]]

    story += [para("Scan record", "Heading1"), table(
        ["Scan", "Asset", "Type", "Status", "Open ports"],
        [[s.id, by_id[s.asset_id].ip_address, s.scan_type.value,
          s.status.value, ", ".join(
              str(p["port"])
              for p in (s.results or {}).get("open_ports", [])) or "-"]
         for s in scans[:30]], [40, 120, 110, 80, 149])]

    story.append(para("Changes since the previous scan", "Heading1"))
    changes = []
    for a in assets:
        done = [s for s in scans if s.asset_id == a.id and s.results
                and s.status == ScanStatus.completed][:2]
        if len(done) == 2:
            diff = compare(done[1].results, done[0].results)
            changes.append(para(
                f"{a.ip_address}: {diff['ports_compared']} ports compared. "
                f"Newly open: {diff['newly_open'] or 'none'}. No longer open: "
                f"{diff['no_longer_open'] or 'none'}. Changed: "
                f"{diff['service_changed'] or 'none'}."))
    story += changes or [para("Not enough completed scans to compare.")]

    story += [Spacer(1, 12), para("Limitations", "Heading1"), para(
        "Potential findings are unverified version matches. Backported fixes "
        "cause false positives and incomplete NVD data causes misses. Only "
        "the listed ports were checked. Priority scores are a project "
        "heuristic, not an industry standard.")]

    output = BytesIO()
    SimpleDocTemplate(output, title="NetSentry report", leftMargin=48,
                      rightMargin=48).build(
        story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()
