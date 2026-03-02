"""
report_gen.py – Generate Excel / Word / PDF reports from CVE results.
"""
import io
import os
from datetime import datetime
from database import get_task, get_top20, get_by_component, get_cve_results

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)


def _severity_color_excel(sev: str):
    """Return (fill_hex, font_hex) for openpyxl."""
    palette = {
        "CRITICAL": ("C00000", "FFFFFF"),
        "HIGH":     ("FF0000", "FFFFFF"),
        "MEDIUM":   ("FFC000", "000000"),
        "LOW":      ("FFFF00", "000000"),
        "NONE":     ("FFFFFF", "000000"),
    }
    return palette.get(sev.upper(), ("FFFFFF", "000000"))


# ══════════════════════════════════════════════════════════════════════════════
# Excel
# ══════════════════════════════════════════════════════════════════════════════

def generate_excel(task_id: int) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import PatternFill, Font, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    task  = get_task(task_id)
    top20 = get_top20(task_id)
    by_comp = get_by_component(task_id)
    all_cves = get_cve_results(task_id)

    wb = Workbook()
    thin = Side(border_style="thin", color="AAAAAA")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_header(ws, row_idx, cols):
        for col in range(1, cols + 1):
            c = ws.cell(row=row_idx, column=col)
            c.fill    = PatternFill("solid", fgColor="2E74B5")
            c.font    = Font(bold=True, color="FFFFFF", size=11)
            c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            c.border  = border

    def style_data(ws, row_idx, cols, sev=""):
        fill_hex, font_hex = _severity_color_excel(sev) if sev else ("FFFFFF", "000000")
        for col in range(1, cols + 1):
            c = ws.cell(row=row_idx, column=col)
            if sev:
                c.fill = PatternFill("solid", fgColor=fill_hex)
                c.font = Font(color=font_hex, size=10)
            else:
                c.font = Font(size=10)
            c.alignment = Alignment(vertical="top", wrap_text=True)
            c.border    = border

    # ── Sheet 1: Summary ──────────────────────────────────────────────────────
    ws1 = wb.active
    ws1.title = "摘要"
    ws1.column_dimensions["A"].width = 25
    ws1.column_dimensions["B"].width = 40

    summary_rows = [
        ("報告標題", "SBOM 漏洞掃描報告"),
        ("任務名稱", task["name"] if task else str(task_id)),
        ("生成時間", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("CVE 總數", str(len(all_cves))),
        ("CRITICAL",  str(sum(1 for r in all_cves if r["severity"]=="CRITICAL"))),
        ("HIGH",      str(sum(1 for r in all_cves if r["severity"]=="HIGH"))),
        ("MEDIUM",    str(sum(1 for r in all_cves if r["severity"]=="MEDIUM"))),
        ("LOW",       str(sum(1 for r in all_cves if r["severity"]=="LOW"))),
        ("元件數量",  str(len(by_comp))),
    ]
    ws1.append(["項目", "內容"])
    style_header(ws1, 1, 2)
    for i, (k, v) in enumerate(summary_rows, start=2):
        ws1.append([k, v])
        ws1.row_dimensions[i].height = 20

    # ── Sheet 2: Top 20 CVSS ─────────────────────────────────────────────────
    ws2 = wb.create_sheet("Top20 CVSS排序")
    headers = ["排名","CVE ID","元件","版本","CVSS 評分","嚴重性","描述","修補建議","NVD 連結"]
    ws2.append(headers)
    style_header(ws2, 1, len(headers))
    col_w = [6, 18, 20, 12, 10, 10, 50, 45, 50]
    for i, w in enumerate(col_w, 1):
        ws2.column_dimensions[get_column_letter(i)].width = w

    for rank, row in enumerate(top20, 1):
        sev = row["severity"] or "NONE"
        ws2.append([
            rank, row["cve_id"], row["component"], row["component_ver"],
            row["cvss_score"], sev, row["description"],
            row["remediation"], row["nvd_url"]
        ])
        style_data(ws2, rank + 1, len(headers), sev)
        ws2.row_dimensions[rank + 1].height = 50

    # ── Sheet 3: 依元件分組 ──────────────────────────────────────────────────
    ws3 = wb.create_sheet("依元件分組CVE")
    headers3 = ["元件","版本","CVE ID","CVSS","嚴重性","描述","修補建議","NVD 連結"]
    ws3.append(headers3)
    style_header(ws3, 1, len(headers3))
    col_w3 = [20, 12, 18, 8, 10, 50, 45, 50]
    for i, w in enumerate(col_w3, 1):
        ws3.column_dimensions[get_column_letter(i)].width = w

    r_idx = 2
    for comp, cves in sorted(by_comp.items()):
        for cv in cves:
            sev = cv["severity"] or "NONE"
            ws3.append([
                comp, cv["component_ver"], cv["cve_id"],
                cv["cvss_score"], sev, cv["description"],
                cv["remediation"], cv["nvd_url"]
            ])
            style_data(ws3, r_idx, len(headers3), sev)
            ws3.row_dimensions[r_idx].height = 50
            r_idx += 1

    # ── Sheet 4: 修補策略 ────────────────────────────────────────────────────
    ws4 = wb.create_sheet("建議修補策略")
    ws4.column_dimensions["A"].width = 22
    ws4.column_dimensions["B"].width = 25
    ws4.column_dimensions["C"].width = 15
    ws4.column_dimensions["D"].width = 60
    ws4.append(["元件","CVE ID","嚴重性","建議修補策略"])
    style_header(ws4, 1, 4)
    r_idx = 2
    for cv in all_cves:
        sev = cv["severity"] or "NONE"
        ws4.append([cv["component"], cv["cve_id"], sev, cv["remediation"]])
        style_data(ws4, r_idx, 4, sev)
        ws4.row_dimensions[r_idx].height = 60
        r_idx += 1

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ══════════════════════════════════════════════════════════════════════════════
# Word
# ══════════════════════════════════════════════════════════════════════════════

def generate_word(task_id: int) -> bytes:
    from docx import Document
    from docx.shared import Pt, RGBColor, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement

    task     = get_task(task_id)
    top20    = get_top20(task_id)
    by_comp  = get_by_component(task_id)
    all_cves = get_cve_results(task_id)

    SEV_COLORS = {
        "CRITICAL": RGBColor(0xC0, 0x00, 0x00),
        "HIGH":     RGBColor(0xFF, 0x00, 0x00),
        "MEDIUM":   RGBColor(0xFF, 0xC0, 0x00),
        "LOW":      RGBColor(0xFF, 0xFF, 0x00),
    }

    doc = Document()
    for sec in doc.sections:
        sec.top_margin    = Cm(2)
        sec.bottom_margin = Cm(2)
        sec.left_margin   = Cm(2.5)
        sec.right_margin  = Cm(2.5)

    def h(text, level=1, color=RGBColor(0x2E, 0x74, 0xB5)):
        p = doc.add_paragraph()
        r = p.add_run(text)
        r.bold = True
        r.font.size = Pt(16 - (level - 1) * 2)
        r.font.color.rgb = color
        return p

    def cell_bg(cell, hex6: str):
        tc   = cell._tc
        tcPr = tc.get_or_add_tcPr()
        shd  = OxmlElement("w:shd")
        shd.set(qn("w:val"),   "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"),  hex6)
        tcPr.append(shd)

    # Title
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    tr = title.add_run("SBOM 漏洞掃描報告")
    tr.bold = True; tr.font.size = Pt(22)
    tr.font.color.rgb = RGBColor(0x1F, 0x49, 0x7D)
    doc.add_paragraph(f"任務：{task['name'] if task else task_id}   生成時間：{datetime.now().strftime('%Y-%m-%d %H:%M')}")

    # Summary
    h("1. 摘要")
    tbl = doc.add_table(rows=1, cols=2)
    tbl.style = "Table Grid"
    for row_data in [
        ("CVE 總數",     str(len(all_cves))),
        ("CRITICAL",    str(sum(1 for r in all_cves if r["severity"]=="CRITICAL"))),
        ("HIGH",        str(sum(1 for r in all_cves if r["severity"]=="HIGH"))),
        ("MEDIUM",      str(sum(1 for r in all_cves if r["severity"]=="MEDIUM"))),
        ("LOW",         str(sum(1 for r in all_cves if r["severity"]=="LOW"))),
        ("受影響元件數", str(len(by_comp))),
    ]:
        row = tbl.add_row()
        row.cells[0].text = row_data[0]
        row.cells[1].text = row_data[1]
        for p in row.cells[0].paragraphs:
            for run in p.runs: run.bold = True

    doc.add_paragraph()

    # Top 20
    h("2. Top 20 CVSS 排序清單")
    tbl2 = doc.add_table(rows=1, cols=6)
    tbl2.style = "Table Grid"
    hdr = tbl2.rows[0]
    for i, txt in enumerate(["#","CVE ID","元件","版本","CVSS","嚴重性"]):
        hdr.cells[i].text = txt
        cell_bg(hdr.cells[i], "2E74B5")
        for run in hdr.cells[i].paragraphs[0].runs:
            run.bold = True; run.font.color.rgb = RGBColor(0xFF,0xFF,0xFF)
            run.font.size = Pt(9)

    for rank, cv in enumerate(top20, 1):
        row = tbl2.add_row()
        row.cells[0].text = str(rank)
        row.cells[1].text = cv["cve_id"]
        row.cells[2].text = cv["component"]
        row.cells[3].text = cv["component_ver"] or ""
        row.cells[4].text = str(cv["cvss_score"])
        row.cells[5].text = cv["severity"] or ""
        for c in row.cells:
            for p in c.paragraphs:
                for run in p.runs: run.font.size = Pt(9)

    doc.add_paragraph()

    # By component
    h("3. 依元件分組完整 CVE 清單")
    for comp, cves in sorted(by_comp.items()):
        h(f"  {comp}", level=2)
        tbl3 = doc.add_table(rows=1, cols=5)
        tbl3.style = "Table Grid"
        hdr3 = tbl3.rows[0]
        for i, txt in enumerate(["CVE ID","CVSS","嚴重性","NVD 連結","修補建議"]):
            hdr3.cells[i].text = txt
            cell_bg(hdr3.cells[i], "2E74B5")
            for run in hdr3.cells[i].paragraphs[0].runs:
                run.bold = True; run.font.color.rgb = RGBColor(0xFF,0xFF,0xFF)
                run.font.size = Pt(8)
        for cv in cves:
            row = tbl3.add_row()
            row.cells[0].text = cv["cve_id"]
            row.cells[1].text = str(cv["cvss_score"])
            row.cells[2].text = cv["severity"] or ""
            row.cells[3].text = cv["nvd_url"] or ""
            row.cells[4].text = (cv["remediation"] or "")[:200]
            for c in row.cells:
                for p in c.paragraphs:
                    for run in p.runs: run.font.size = Pt(8)
        doc.add_paragraph()

    # Remediation
    h("4. 建議修補策略")
    doc.add_paragraph(
        "根據 CVSS 嚴重性分級，建議按以下優先序處理："
    )
    for item in ["CRITICAL / HIGH：立即升版或套用 patch，若無修補包則啟用防火牆隔離",
                 "MEDIUM：排入下一個維護窗口升版或 backport",
                 "LOW：納入常規更新週期，監控後續修補進度"]:
        doc.add_paragraph(item, style="List Bullet")

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# ══════════════════════════════════════════════════════════════════════════════
# PDF
# ══════════════════════════════════════════════════════════════════════════════

def generate_pdf(task_id: int) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    )
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    # Try to register a CJK font for Chinese
    font_name = "Helvetica"
    for fp in [
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJKtc-Regular.otf",
        "/System/Library/Fonts/PingFang.ttc",
    ]:
        if os.path.exists(fp):
            try:
                pdfmetrics.registerFont(TTFont("NotoSansCJK", fp))
                font_name = "NotoSansCJK"
            except Exception:
                pass
            break

    task     = get_task(task_id)
    top20    = get_top20(task_id)
    by_comp  = get_by_component(task_id)
    all_cves = get_cve_results(task_id)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
                            rightMargin=2*cm, leftMargin=2*cm,
                            topMargin=2*cm, bottomMargin=2*cm)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("title", fontName=font_name, fontSize=20, spaceAfter=8,
                                  alignment=1, textColor=colors.HexColor("#1F497D"))
    h1 = ParagraphStyle("h1", fontName=font_name, fontSize=14, spaceAfter=4,
                          textColor=colors.HexColor("#2E74B5"), leading=18)
    h2 = ParagraphStyle("h2", fontName=font_name, fontSize=11, spaceAfter=3,
                          textColor=colors.HexColor("#2E74B5"), leading=14)
    body = ParagraphStyle("body", fontName=font_name, fontSize=9, leading=13)

    SEV_COLORS_PDF = {
        "CRITICAL": colors.HexColor("#C00000"),
        "HIGH":     colors.red,
        "MEDIUM":   colors.HexColor("#FFC000"),
        "LOW":      colors.HexColor("#FFFF00"),
        "NONE":     colors.white,
    }

    story = []
    task_name = task["name"] if task else str(task_id)
    story.append(Paragraph("SBOM 漏洞掃描報告", title_style))
    story.append(Paragraph(f"任務：{task_name}　生成時間：{datetime.now().strftime('%Y-%m-%d %H:%M')}", body))
    story.append(Spacer(1, 0.3*cm))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#2E74B5")))
    story.append(Spacer(1, 0.3*cm))

    # Summary table
    story.append(Paragraph("1. 摘要", h1))
    sum_data = [
        ["項目",        "數量"],
        ["CVE 總數",     str(len(all_cves))],
        ["CRITICAL",    str(sum(1 for r in all_cves if r["severity"]=="CRITICAL"))],
        ["HIGH",        str(sum(1 for r in all_cves if r["severity"]=="HIGH"))],
        ["MEDIUM",      str(sum(1 for r in all_cves if r["severity"]=="MEDIUM"))],
        ["LOW",         str(sum(1 for r in all_cves if r["severity"]=="LOW"))],
        ["受影響元件數",  str(len(by_comp))],
    ]
    sum_tbl = Table(sum_data, colWidths=[6*cm, 8*cm])
    sum_tbl.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0), colors.HexColor("#2E74B5")),
        ("TEXTCOLOR",   (0,0), (-1,0), colors.white),
        ("FONTNAME",    (0,0), (-1,-1), font_name),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("GRID",        (0,0), (-1,-1), 0.5, colors.grey),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.HexColor("#DFF0F8"), colors.white]),
    ]))
    story.append(sum_tbl)
    story.append(Spacer(1, 0.5*cm))

    # Top 20
    story.append(Paragraph("2. Top 20 CVSS 排序清單", h1))
    top_data = [["#","CVE ID","元件","版本","CVSS","嚴重性"]]
    for rank, cv in enumerate(top20, 1):
        top_data.append([
            str(rank), cv["cve_id"], cv["component"],
            cv["component_ver"] or "", str(cv["cvss_score"]),
            cv["severity"] or ""
        ])
    top_tbl = Table(top_data, colWidths=[1*cm, 3.5*cm, 4*cm, 2.5*cm, 2*cm, 2.5*cm])
    ts = TableStyle([
        ("BACKGROUND", (0,0),(-1,0), colors.HexColor("#2E74B5")),
        ("TEXTCOLOR",  (0,0),(-1,0), colors.white),
        ("FONTNAME",   (0,0),(-1,-1), font_name),
        ("FONTSIZE",   (0,0),(-1,-1), 8),
        ("GRID",       (0,0),(-1,-1), 0.5, colors.grey),
        ("VALIGN",     (0,0),(-1,-1), "MIDDLE"),
    ])
    for i, cv in enumerate(top20, 1):
        sev = (cv["severity"] or "NONE").upper()
        bg  = SEV_COLORS_PDF.get(sev, colors.white)
        ts.add("BACKGROUND", (0, i), (-1, i), bg)
    top_tbl.setStyle(ts)
    story.append(top_tbl)
    story.append(Spacer(1, 0.5*cm))

    # By component (first 3 components for brevity in PDF)
    story.append(Paragraph("3. 依元件分組 CVE 清單（前 3 個元件）", h1))
    for comp, cves in list(sorted(by_comp.items()))[:3]:
        story.append(Paragraph(comp, h2))
        comp_data = [["CVE ID","CVSS","嚴重性","NVD 連結"]]
        for cv in cves[:10]:
            comp_data.append([
                cv["cve_id"], str(cv["cvss_score"]),
                cv["severity"] or "",
                cv["nvd_url"] or ""
            ])
        ct = Table(comp_data, colWidths=[3.5*cm, 2*cm, 2.5*cm, 7.5*cm])
        ct.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0), colors.HexColor("#2E74B5")),
            ("TEXTCOLOR", (0,0),(-1,0), colors.white),
            ("FONTNAME",  (0,0),(-1,-1), font_name),
            ("FONTSIZE",  (0,0),(-1,-1), 8),
            ("GRID",      (0,0),(-1,-1), 0.5, colors.grey),
        ]))
        story.append(ct)
        story.append(Spacer(1, 0.3*cm))

    # Remediation
    story.append(Paragraph("4. 建議修補策略", h1))
    for item in [
        "CRITICAL / HIGH：立即升版或套用 patch，若無修補包則啟用防火牆隔離",
        "MEDIUM：排入下一個維護窗口升版或 backport patch",
        "LOW：納入常規更新週期，監控廠商安全公告",
        "全部：定期重新掃描 SBOM，追蹤 NVD 更新",
    ]:
        story.append(Paragraph(f"• {item}", body))
    story.append(Spacer(1, 0.3*cm))
    story.append(Paragraph("（完整報告請參閱 Excel / Word 版本）", body))

    doc.build(story)
    return buf.getvalue()
