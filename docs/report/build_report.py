"""Build output/pdf/CipherLink-Report.pdf from report.md, the captured evidence and screenshots.

Run from the project folder:  uv run --with reportlab python docs/report/build_report.py
"""

import json
import re
import sys
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    Image,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Preformatted,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

HERE = Path(__file__).parent
ROOT = HERE.parent.parent
EVIDENCE = HERE / "evidence"
OUT = ROOT / "output" / "pdf" / "CipherLink-Report.pdf"
FONTS = Path("C:/Windows/Fonts")

# Names and student IDs stay on the author's computer: the file is git-ignored. When it
# exists, the copy built for submission lists them; the public copy never does.
AUTHORS_FILE = HERE / "authors.local.txt"
AUTHORS = (
    [line.split("; ") for line in AUTHORS_FILE.read_text(encoding="utf-8").splitlines() if line]
    if AUTHORS_FILE.exists() and "--public" not in sys.argv
    else []
)
if AUTHORS:
    OUT = OUT.with_name("CipherLink-Report-submission.pdf")

for name, file in [
    ("Body", "arial.ttf"),
    ("Body-Bold", "arialbd.ttf"),
    ("Body-Italic", "ariali.ttf"),
    ("Body-BoldItalic", "arialbi.ttf"),
    ("Mono", "consola.ttf"),
]:
    pdfmetrics.registerFont(TTFont(name, FONTS / file))
pdfmetrics.registerFontFamily(
    "Body", normal="Body", bold="Body-Bold", italic="Body-Italic", boldItalic="Body-BoldItalic"
)

INK = colors.HexColor("#202428")
NAVY = colors.HexColor("#1d3557")
GREY = colors.HexColor("#6b7280")
LINE = colors.HexColor("#c9ced6")
SHADE = colors.HexColor("#eef1f5")

body = ParagraphStyle("body", fontName="Body", fontSize=10, leading=14, textColor=INK, spaceAfter=6)
cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11, spaceAfter=0)
head = ParagraphStyle("head", parent=cell, fontName="Body-Bold", textColor=colors.white)
tiny = ParagraphStyle("tiny", parent=cell, fontSize=7.4, leading=9.4)
tinyhead = ParagraphStyle("tinyhead", parent=tiny, fontName="Body-Bold", textColor=colors.white)
h1 = ParagraphStyle(
    "h1", parent=body, fontName="Body-Bold", fontSize=17, leading=21, textColor=NAVY, spaceAfter=10
)
h2 = ParagraphStyle(
    "h2", parent=h1, fontSize=12.5, leading=16, spaceBefore=8, spaceAfter=6, keepWithNext=1
)
h3 = ParagraphStyle("h3", parent=h2, fontSize=10.5, leading=14, spaceBefore=4, spaceAfter=4)
bullet = ParagraphStyle("bullet", parent=body, leftIndent=14, bulletIndent=4, spaceAfter=2)
code = ParagraphStyle(
    "code", fontName="Mono", fontSize=7.6, leading=9.6, textColor=INK, backColor=SHADE,
    borderPadding=5, spaceBefore=6, spaceAfter=10, leftIndent=5, rightIndent=5,
)  # fmt: skip
caption = ParagraphStyle("caption", parent=cell, textColor=GREY, spaceAfter=12, spaceBefore=4)


def inline(text: str) -> str:
    """Markdown-like inline markup to ReportLab paragraph markup."""
    spans: list[str] = []

    def keep(match):
        spans.append(match.group(1).replace("&", "&amp;").replace("<", "&lt;"))
        return f"\x00{len(spans) - 1}\x00"

    text = re.sub(r"`([^`]*)`", keep, text)
    text = text.replace("\\|", "|").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\*(?=\S)(.+?)(?<=\S)\*", r"<i>\1</i>", text)
    text = re.sub(r"\^\{([^}]*)\}", r"<super>\1</super>", text)
    text = re.sub(r"_\{([^}]*)\}", r"<sub>\1</sub>", text)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2" color="#1d4ed8">\1</a>', text)
    return re.sub(
        r"\x00(\d+)\x00", lambda m: f'<font name="Mono">{spans[int(m.group(1))]}</font>', text
    )


def table(rows, width, small=False, widths=None, status_column=None):
    hs, cs = (tinyhead, tiny) if small else (head, cell)
    columns = len(rows[0])
    if widths is None:
        # Share the width in proportion to the typical length of each column, within limits.
        weights = []
        for i in range(columns):
            lengths = [len(r[i]) for r in rows]
            typical = sum(lengths) / len(lengths)
            longest_word = max(len(w) for r in rows for w in r[i].split() or [""])
            weights.append(max(min(typical, 90), longest_word * 0.9, 7))
        widths = [width * w / sum(weights) for w in weights]
        # No column may be narrower than its longest ordinary word.
        floors = []
        for i in range(columns):
            words = [w.strip("`*") for r in rows for w in r[i].split()]
            longest = max(
                pdfmetrics.stringWidth(w, "Body-Bold", cs.fontSize) for w in words or [""]
            )
            floors.append(min(longest + 11, width * 0.22))
        widths = [max(w, f) for w, f in zip(widths, floors, strict=True)]
        excess = sum(widths) - width
        slack = [w - f for w, f in zip(widths, floors, strict=True)]
        widths = [w - excess * s / sum(slack) for w, s in zip(widths, slack, strict=True)]
    data = [[Paragraph(inline(c), hs if r == 0 else cs) for c in row] for r, row in enumerate(rows)]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f8fa")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    if status_column is not None:
        for r, row in enumerate(rows[1:], 1):
            tone = {"Fully": "#dcefe3", "Partially": "#fbeec9", "Not ": "#e8e8e8"}
            for prefix, colour in tone.items():
                if row[status_column].startswith(prefix):
                    at = (status_column, r)
                    style.append(("BACKGROUND", at, at, colors.HexColor(colour)))
    t = Table(data, colWidths=widths, repeatRows=1, spaceBefore=4, spaceAfter=10)
    t.setStyle(TableStyle(style))
    return t


# --- diagrams -----------------------------------------------------------------------------


def arrow(d, x1, y1, x2, y2, colour=INK):
    d.add(Line(x1, y1, x2, y2, strokeColor=colour, strokeWidth=0.8))
    dx, dy = x2 - x1, y2 - y1
    length = (dx * dx + dy * dy) ** 0.5
    ux, uy = dx / length, dy / length
    bx, by = x2 - 6 * ux, y2 - 6 * uy
    d.add(
        Polygon(
            [x2, y2, bx - 2.6 * uy, by + 2.6 * ux, bx + 2.6 * uy, by - 2.6 * ux],
            fillColor=colour,
            strokeColor=colour,
        )
    )


def label(d, x, y, text, size=7.6, font="Body", anchor="middle", colour=INK):
    d.add(String(x, y, text, fontName=font, fontSize=size, textAnchor=anchor, fillColor=colour))


def box(d, x, y, w, h, title, lines=()):
    d.add(Rect(x, y, w, h, rx=5, ry=5, fillColor=SHADE, strokeColor=NAVY, strokeWidth=0.8))
    label(d, x + w / 2, y + h - 13, title, 9, "Body-Bold", colour=NAVY)
    for i, text in enumerate(lines):
        label(d, x + w / 2, y + h - 26 - 10 * i, text, 7.4)


def architecture(width):
    d = Drawing(width, 250)
    w = 170
    box(
        d,
        (width - w) / 2,
        176,
        w,
        72,
        "Certificate Authority :8000",
        ["CA key pair and root certificate", "identity registry", "enroll, renew, retrieve"],
    )
    lines = ["own private key", "own certificate", "trusted_ca.crt", "web GUI on loopback"]
    box(d, 0, 10, w, 84, "Instance ahmad :8001", lines)
    box(d, width - w, 10, w, 84, "Instance martin :8002", lines)
    arrow(d, 75, 94, (width - w) / 2 + 20, 176)
    arrow(d, width - 75, 94, (width + w) / 2 - 20, 176)
    label(d, 62, 150, "HTTP: /enroll, /renew,", anchor="start")
    label(d, 62, 140, "/certificates/{name}", anchor="start")
    label(d, width - 62, 150, "same CA calls", anchor="end")
    arrow(d, w, 64, width - w, 64)
    arrow(d, width - w, 36, w, 36)
    label(d, width / 2, 69, "POST /handshake, /messages")
    label(d, width / 2, 41, "replies: B's own session")
    return d


def sequence(width, actors, steps):
    """steps: (source, target, text) for a message; (actor, actor, text) for local work."""
    gap = 26
    height = 40 + gap * len(steps) + 8
    d = Drawing(width, height)
    xs = [width * (i + 0.5) / len(actors) for i in range(len(actors))]
    for x, name in zip(xs, actors, strict=True):
        d.add(Rect(x - 55, height - 20, 110, 18, rx=4, ry=4, fillColor=NAVY, strokeColor=NAVY))
        label(d, x, height - 14, name, 8.5, "Body-Bold", colour=colors.white)
        d.add(Line(x, 0, x, height - 20, strokeColor=LINE, strokeDashArray=[3, 3]))
    for i, (a, b, text) in enumerate(steps):
        y = height - 45 - gap * i
        if a == b:
            w = pdfmetrics.stringWidth(text, "Body", 7.6) + 12
            x = min(max(xs[a] - w / 2, 0), width - w)
            d.add(Rect(x, y - 5, w, 15, rx=3, ry=3, fillColor=SHADE, strokeColor=LINE))
            label(d, x + w / 2, y, text)
        else:
            arrow(d, xs[a], y, xs[b], y)
            label(d, (xs[a] + xs[b]) / 2, y + 4, text)
    return d


def diagram(name, width):
    if name == "architecture":
        return architecture(width)
    if name == "initialization":
        return sequence(width, ["Instance", "Local files", "CA"], [
            (0, 1, "read config.json and trusted_ca.crt"),
            (0, 1, "read certificate.crt, check validity"),
            (0, 0, "load private.key, or generate RSA-2048 (first start)"),
            (0, 2, "missing: POST /enroll"),
            (0, 2, "expired: POST /renew"),
            (2, 0, "certificate"),
            (0, 0, "verify against trusted root"),
            (0, 1, "store certificate.crt"),
        ])  # fmt: skip
    if name == "enrollment":
        return sequence(width, ["Instance", "Certificate Authority"], [
            (0, 0, "generate key pair; build and sign CSR"),
            (0, 0, "proof = HMAC(token, CSR)"),
            (0, 1, "POST /enroll {csr, proof}"),
            (1, 1, "verify CSR signature, identity, proof"),
            (1, 1, "sign X.509 certificate; record it"),
            (1, 0, "201 {certificate}"),
            (0, 0, "verify, then store"),
        ])  # fmt: skip
    if name == "handshake":
        return sequence(width, ["Instance A", "Certificate Authority", "Instance B"], [
            (0, 1, "GET /certificates/B"),
            (1, 0, "B's certificate"),
            (0, 0, "verify; extract B's public key"),
            (0, 0, "secret -> RSA-OAEP; sign handshake"),
            (0, 2, "POST /handshake"),
            (2, 1, "GET /certificates/A"),
            (1, 2, "A's certificate"),
            (2, 2, "verify A and signature; decrypt"),
            (2, 0, "201 {confirmation, signature}"),
            (0, 0, "check both; HKDF keys ready"),
        ])  # fmt: skip
    if name == "message":
        return sequence(width, ["User A", "Instance A", "Instance B", "User B"], [
            (0, 1, "text"),
            (1, 1, "AES-CBC, then HMAC"),
            (1, 2, "POST /messages"),
            (2, 2, "check MAC, decrypt, check seq"),
            (2, 1, "201 delivered"),
            (2, 3, "show text"),
        ])  # fmt: skip
    raise ValueError(name)


# --- evidence -----------------------------------------------------------------------------

RESULTS = json.loads((EVIDENCE / "results.json").read_text(encoding="utf-8"))
CAPTURE = json.loads((EVIDENCE / "http_capture.json").read_text(encoding="utf-8"))


def shorten(value, limit=64):
    if isinstance(value, dict):
        return {k: shorten(v, limit) for k, v in value.items()}
    if isinstance(value, list):
        return [shorten(v, limit) for v in value]
    if isinstance(value, str) and value.startswith("-----BEGIN"):
        lines = value.strip().splitlines()
        return f"{lines[0]} {lines[1][:24]}… {lines[-1]}"
    if isinstance(value, str) and len(value) > limit and " " not in value:
        return value[: limit - 16] + "…"
    return value


def wrap(text, width=104):
    out = []
    for line in text.splitlines():
        while len(line) > width:
            cut = line.rfind(" ", 40, width)
            cut = cut if cut > 0 else width
            out.append(line[:cut])
            line = "    " + line[cut:].lstrip()
        out.append(line)
    return "\n".join(out)


def block(text):
    return Preformatted(wrap(text), code)


def capture(method, path, status):
    for x in CAPTURE:
        if (x["method"], x["path"], x["status"]) == (method, path, int(status)):
            text = f"{method} {path}\n"
            if x["request"]:
                text += json.dumps(shorten(x["request"]), indent=2, ensure_ascii=False) + "\n"
            text += f"\nHTTP {x['status']}\n"
            text += json.dumps(shorten(x["response"]), indent=2, ensure_ascii=False)
            return block(text)
    raise ValueError(f"no capture for {method} {path} {status}")


def result(key):
    value = RESULTS[key]
    if key == "setup_output":
        return block(value)
    if key == "expiry_activity":
        return block("\n".join(f"[{e['level']:<5}] {e['text']}" for e in value))
    return block(json.dumps(shorten(value), indent=2, ensure_ascii=False))


def evidence_file(name):
    return block((EVIDENCE / name).read_text(encoding="utf-8").strip())


ERRORS = [
    ("Malformed handshake", "malformed_handshake"),
    ("Body is not JSON", "not_json"),
    ("Wrong enrollment proof", "enroll_wrong_proof"),
    ("Stale renewal request", "renew_stale_timestamp"),
    ("Unknown certificate", "cert_not_found"),
    ("Unknown recipient", "unknown_recipient"),
    ("Replayed message", "replay"),
    ("Forged authentication tag", "forged_tag"),
    ("Altered certificate", "tampered_send"),
    ("Expired peer certificate", "send_after_expiry"),
    ("CA unavailable", "ca_down_new_session"),
    ("Peer unavailable", "peer_down"),
    ("Missing GUI header", "ui_without_header"),
    ("Duplicate identity", "admin_duplicate"),
]


def errors(width):
    rows = [["Case", "HTTP", "Code", "Message returned"]]
    for title, key in ERRORS:
        r = RESULTS[key]
        e = r["body"]["error"]
        rows.append([title, str(r["status"]), f"`{e['code']}`", e["message"]])
    return table(rows, width, widths=[width * f for f in (0.2, 0.08, 0.24, 0.48)])


def matrix(width):
    rows = [["ID", "Official requirement", "Implementation location", "Implementation explanation",
             "Verification evidence", "Status"]]  # fmt: skip
    for line in (HERE / "matrix.txt").read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append([part.strip() for part in line.split(" ; ")])
            assert len(rows[-1]) == 6, line
    fractions = (0.035, 0.155, 0.17, 0.3, 0.235, 0.105)
    return table(rows, width, True, [width * f for f in fractions], status_column=5)


# --- document -----------------------------------------------------------------------------

PORTRAIT_WIDTH = A4[0] - 40 * mm
LANDSCAPE_WIDTH = A4[1] - 30 * mm


class Report(BaseDocTemplate):
    def afterFlowable(self, flowable):
        level = getattr(flowable, "toc_level", None)
        if level is not None:
            text = flowable.getPlainText()
            key = f"h{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level, closed=level > 0)
            self.notify("TOCEntry", (level, text, self.page, key))


def footer(canvas, doc):
    if doc.page == 1:
        return
    width = canvas._pagesize[0]
    canvas.setFont("Body", 8)
    canvas.setFillColor(GREY)
    canvas.drawString(20 * mm, 10 * mm, "CipherLink: End-to-End Messaging Application")
    canvas.drawRightString(width - 20 * mm, 10 * mm, str(doc.page))


def cover():
    centre = ParagraphStyle("c", parent=body, alignment=1, fontSize=12, leading=18)
    title = ParagraphStyle(
        "t", parent=centre, fontName="Body-Bold", fontSize=26, leading=32, textColor=NAVY
    )
    return [
        Spacer(1, 55 * mm),
        Paragraph("CipherLink", title),
        Spacer(1, 4 * mm),
        Paragraph("<b>Secure Communication. Verified Identity.</b>", centre),
        Spacer(1, 10 * mm),
        Paragraph("End-to-End Messaging Application", centre),
        Spacer(1, 2 * mm),
        Paragraph(
            "Secure Messaging with Certificate-Based Authentication Using a Simple PKI", centre
        ),
        Spacer(1, 18 * mm),
        *(
            [
                Spacer(1, 36 * mm),
                Paragraph("Prepared by", centre),
                Spacer(1, 3 * mm),
                Table(
                    [[Paragraph(name, body), Paragraph(number, body)] for name, number in AUTHORS],
                    colWidths=[62 * mm, 30 * mm],
                ),
            ]
            if AUTHORS
            else []
        ),
        PageBreak(),
    ]


def toc():
    contents = TableOfContents()
    contents.levelStyles = [
        ParagraphStyle("t0", parent=body, fontName="Body-Bold", spaceAfter=1, spaceBefore=5),
        ParagraphStyle("t1", parent=body, fontSize=9, leading=12, leftIndent=14, spaceAfter=0),
    ]
    return [Paragraph("Contents", h1), contents, PageBreak()]


def heading(text, style, level):
    p = Paragraph(inline(text), style)
    if level is not None:
        p.toc_level = level
    return p


def parse(source):
    story, width = [], PORTRAIT_WIDTH
    lines = source.splitlines()
    i, first_h1 = 0, True
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("@@"):
            name, _, rest = line[2:].partition(" ")
            if name == "cover":
                story += cover()
            elif name == "toc":
                story += toc()
            elif name == "diagram":
                story += [KeepTogether([diagram(rest, width), Spacer(1, 8)])]
            elif name == "capture":
                story.append(capture(*rest.split()))
            elif name == "result":
                story.append(result(rest))
            elif name == "file":
                story.append(evidence_file(rest))
            elif name == "errors":
                story.append(errors(width))
            elif name == "matrix":
                story.append(matrix(width))
            elif name == "image":
                file, _, text = rest.partition("|")
                path = str(HERE / "screenshots" / file.strip())
                height = width * 859 / 1279
                story.append(
                    KeepTogether(
                        [Image(path, width, height), Paragraph(inline(text.strip()), caption)]
                    )
                )
            elif name in ("landscape", "portrait"):
                width = LANDSCAPE_WIDTH if name == "landscape" else PORTRAIT_WIDTH
                story += [NextPageTemplate(name), PageBreak()]
                first_h1 = True
            i += 1
        elif line.startswith("```"):
            j = i + 1
            while not lines[j].startswith("```"):
                j += 1
            story.append(block("\n".join(lines[i + 1 : j])))
            i = j + 1
        elif line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in re.split(r"(?<!\\)\|", lines[i].strip())[1:-1]]
                if not all(set(c) <= set("-: ") for c in cells):
                    rows.append(cells)
                i += 1
            story.append(table(rows, width))
        elif line.startswith("# "):
            if not first_h1:
                story.append(CondPageBreak(110 * mm))
                story.append(Spacer(1, 10))
            first_h1 = False
            story.append(heading(line[2:], h1, 0))
            i += 1
        elif line.startswith("## "):
            following = next((x for x in lines[i + 1 :] if x.strip()), "")
            room = 100 if following.startswith("@@diagram") else 35
            story += [CondPageBreak(room * mm), heading(line[3:], h2, 1)]
            i += 1
        elif line.startswith("### "):
            story += [CondPageBreak(25 * mm), heading(line[4:], h3, None)]
            i += 1
        elif line.startswith("- "):
            story.append(Paragraph(inline(line[2:]), bullet, bulletText="•"))
            i += 1
        elif re.match(r"\d+\. ", line):
            number, text = line.split(" ", 1)
            story.append(Paragraph(inline(text), bullet, bulletText=number))
            i += 1
        else:
            story.append(Paragraph(inline(line), body))
            i += 1
    return story


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = Report(
        str(OUT),
        pagesize=A4,
        title="CipherLink: End-to-End Messaging Application",
        author=", ".join(name for name, _ in AUTHORS) or "CipherLink",
    )
    wide = landscape(A4)
    doc.addPageTemplates(
        [
            PageTemplate(
                "portrait",
                [Frame(20 * mm, 16 * mm, PORTRAIT_WIDTH, A4[1] - 32 * mm, 0, 0, 0, 0)],
                onPage=footer,
                pagesize=A4,
            ),
            PageTemplate(
                "landscape",
                [Frame(15 * mm, 16 * mm, LANDSCAPE_WIDTH, wide[1] - 30 * mm, 0, 0, 0, 0)],
                onPage=footer,
                pagesize=wide,
            ),
        ]
    )
    doc.multiBuild(parse((HERE / "report.md").read_text(encoding="utf-8")))
    print(f"wrote {OUT} ({doc.page} pages)")


if __name__ == "__main__":
    main()
