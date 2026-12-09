"""Dependency-free PDF output for the reports.

Reports are read on phones, attached to tickets and printed for sign-off, so each report is also
written as a PDF next to its HTML or markdown. The writer uses the PDF standard fonts (Helvetica,
Helvetica-Bold, Courier) with WinAnsiEncoding, which covers Portuguese and other Latin-1 text, measures
lines with the fonts' published widths and needs no package beyond the standard library.

The document model is a list of blocks:
    ("title", text)  ("subtitle", text)  ("h1", text)  ("h2", text)  ("p", text)  ("muted", text)
    ("bullet", text)  ("code", text)  ("warn", text)  ("rule",)
    ("stats", [(value, label), ...])  ("table", [header, ...], [[cell, ...], ...], weights_or_None)
A cell or paragraph may start with "!sev:<severity> " to be drawn in that severity's colour.
"""
import re
import zlib
from datetime import datetime, timezone

PAGE_W, PAGE_H = 595.28, 841.89  # A4
MARGIN_X, MARGIN_TOP, MARGIN_BOTTOM = 48, 56, 54
WIDTH = PAGE_W - 2 * MARGIN_X

_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
         556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278,
         500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469,
         556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
         278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556,
         556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278,
         556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584,
         556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
         333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]
FONTS = {"F1": ("Helvetica", _HELV), "F2": ("Helvetica-Bold", _BOLD), "F3": ("Courier", None)}
# Accented letters take their base letter's width; other Latin-1 symbols use a typical width.
_BASE = str.maketrans("àáâãäåçèéêëìíîïñòóôõöùúûüýÿÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖÙÚÛÜÝ",
                      "aaaaaaceeeeiiiinooooouuuuyyAAAAAACEEEEIIIINOOOOOUUUUY")
_REPLACE = {"→": "->", "←": "<-", "✓": "v", "✔": "v", "✗": "x", "✘": "x", "≥": ">=", "≤": "<=", "≈": "~", "×": "x",
            " ": " ", " ": " ", " ": " ", "…": "...", "•": "-"}
SEVERITY_RGB = {"critical": (0.55, 0.05, 0.10), "high": (0.78, 0.12, 0.12), "medium": (0.80, 0.42, 0.0),
                "low": (0.13, 0.40, 0.70), "info": (0.40, 0.40, 0.40), "unrated": (0.40, 0.40, 0.40)}
INK, MUTED, ACCENT = (0.10, 0.12, 0.16), (0.42, 0.45, 0.50), (0.10, 0.32, 0.62)


def _clean(text):
    text = "" if text is None else str(text)
    for src, dst in _REPLACE.items():
        text = text.replace(src, dst)
    return "".join(ch if ch in "\t\n" or 32 <= ord(ch) < 256 or ch in "€‚ƒ„†‡ˆ‰Š‹ŒŽ‘’“”–—˜™š›œžŸ" else "?" for ch in text)


def _width(text, font, size):
    if font == "F3":
        return 600 * len(text) * size / 1000
    table = FONTS[font][1]
    total = 0
    for ch in text.translate(_BASE):
        code = ord(ch)
        total += table[code - 32] if 32 <= code <= 126 else (556 if ch.isalpha() else 500)
    return total * size / 1000


def _wrap(text, font, size, width):
    lines = []
    for paragraph in _clean(text).split("\n"):
        words, line = paragraph.split(" "), ""
        for word in words:
            candidate = word if not line else f"{line} {word}"
            if _width(candidate, font, size) <= width:
                line = candidate
                continue
            if line:
                lines.append(line)
            while _width(word, font, size) > width and len(word) > 1:  # a path or hash longer than the column
                cut = len(word)
                while cut > 1 and _width(word[:cut], font, size) > width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            line = word
        lines.append(line)
    return lines


def _escape(text):
    raw = _clean(text).encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _severity_prefix(text):
    match = re.match(r"^!sev:(\w[\w-]*) ", text or "")
    if match:
        return SEVERITY_RGB.get(match.group(1), INK), text[match.end():]
    return None, text


class _Pages:
    def __init__(self, title, footer):
        self.title, self.footer = title, footer
        self.pages, self.ops = [], None
        self.y = 0
        self.new_page()

    def new_page(self):
        self.ops = []
        self.pages.append(self.ops)
        self.y = PAGE_H - MARGIN_TOP

    def ensure(self, height):
        if self.y - height < MARGIN_BOTTOM:
            self.new_page()

    def text(self, x, y, text, font="F1", size=10, rgb=INK):
        self.ops.append(b"BT %.3f %.3f %.3f rg /%s %.1f Tf %.2f %.2f Td (" % (*rgb, font.encode(), size, x, y)
                        + _escape(text) + b") Tj ET")

    def rect(self, x, y, w, h, rgb, stroke=False):
        op = b"%.3f %.3f %.3f %s %.2f %.2f %.2f %.2f re %s" % (*rgb, b"RG" if stroke else b"rg", x, y, w, h,
                                                                 b"S" if stroke else b"f")
        self.ops.append(op)

    def line(self, x1, y1, x2, y2, rgb=(0.85, 0.87, 0.90), width=0.6):
        self.ops.append(b"%.3f %.3f %.3f RG %.2f w %.2f %.2f m %.2f %.2f l S" % (*rgb, width, x1, y1, x2, y2))


def _paragraph(pages, text, font="F1", size=10, rgb=INK, indent=0, leading=1.38, gap=5):
    colour, text = _severity_prefix(text)
    rgb = colour or rgb
    for line in _wrap(text, font, size, WIDTH - indent):
        pages.ensure(size * leading)
        pages.y -= size * leading
        pages.text(MARGIN_X + indent, pages.y, line, font, size, rgb)
    pages.y -= gap


def _table(pages, header, rows, weights=None, size=8.5):
    n = len(header)
    weights = weights or [1] * n
    total = sum(weights)
    widths = [WIDTH * w / total for w in weights]
    pad, leading = 4, size * 1.32

    def row_height(cells, font):
        wrapped = [_wrap(_severity_prefix(str(c))[1], font, size, widths[i] - 2 * pad) for i, c in enumerate(cells)]
        return wrapped, max(len(w) for w in wrapped) * leading + 2 * pad

    def draw(cells, font, shade):
        wrapped, height = row_height(cells, font)
        if pages.y - height < MARGIN_BOTTOM:
            pages.new_page()
            draw_header()
        top = pages.y
        if shade:
            pages.rect(MARGIN_X, top - height, WIDTH, height, shade)
        x = MARGIN_X
        for i, lines in enumerate(wrapped):
            colour, _ = _severity_prefix(str(cells[i]))
            y = top - pad
            for line in lines:
                y -= leading
                pages.text(x + pad, y + 2, line, "F2" if colour else font, size, colour or INK)
            x += widths[i]
        pages.y = top - height
        pages.line(MARGIN_X, pages.y, MARGIN_X + WIDTH, pages.y)

    def draw_header():
        draw(header, "F2", (0.94, 0.95, 0.97))

    pages.ensure(leading * 3 + 4 * pad)
    draw_header()
    for row in rows:
        draw([("" if c is None else c) for c in row] + [""] * (n - len(row)), "F1", None)
    pages.y -= 8


def _stats(pages, items):
    pages.ensure(56)
    count = max(1, len(items))
    gap = 8
    box = (WIDTH - gap * (count - 1)) / count
    top = pages.y - 4
    for i, (value, label) in enumerate(items):
        x = MARGIN_X + i * (box + gap)
        pages.rect(x, top - 46, box, 46, (0.95, 0.96, 0.98))
        colour, value = _severity_prefix(str(value))
        pages.text(x + 8, top - 24, value, "F2", 16, colour or ACCENT)
        for j, line in enumerate(_wrap(label, "F1", 7.5, box - 14)[:2]):
            pages.text(x + 8, top - 35 - j * 8.5, line, "F1", 7.5, MUTED)
    pages.y = top - 58


def render(blocks, *, title, footer=""):
    """PDF bytes for a list of blocks."""
    pages = _Pages(title, footer)
    for block in blocks:
        kind = block[0]
        if kind == "title":
            _paragraph(pages, block[1], "F2", 19, INK, gap=2)
        elif kind == "subtitle":
            _paragraph(pages, block[1], "F1", 10, MUTED, gap=10)
        elif kind == "h1":
            pages.ensure(96)  # keep a heading with the first rows of what follows
            pages.y -= 8
            _paragraph(pages, block[1], "F2", 14, ACCENT, gap=4)
            pages.line(MARGIN_X, pages.y + 1, MARGIN_X + WIDTH, pages.y + 1, (0.75, 0.80, 0.88), 0.8)
            pages.y -= 6
        elif kind == "h2":
            pages.ensure(60)
            pages.y -= 4
            _paragraph(pages, block[1], "F2", 11.5, INK, gap=3)
        elif kind == "p":
            _paragraph(pages, block[1])
        elif kind == "muted":
            _paragraph(pages, block[1], "F1", 8.5, MUTED)
        elif kind == "bullet":
            colour, text = _severity_prefix(block[1])
            lines = _wrap(text, "F1", 10, WIDTH - 14)
            for index, line in enumerate(lines):
                pages.ensure(13.8)
                pages.y -= 13.8
                if index == 0:
                    pages.text(MARGIN_X + 2, pages.y, "-", "F2", 10, colour or ACCENT)
                pages.text(MARGIN_X + 14, pages.y, line, "F1", 10, colour or INK)
            pages.y -= 2
        elif kind == "code":
            _paragraph(pages, block[1], "F3", 8.5, INK, indent=8, leading=1.3)
        elif kind == "warn":
            lines = _wrap(block[1], "F1", 9.5, WIDTH - 20)
            height = len(lines) * 13 + 12
            pages.ensure(height)
            pages.rect(MARGIN_X, pages.y - height, WIDTH, height, (1.0, 0.96, 0.88))
            pages.rect(MARGIN_X, pages.y - height, 3, height, (0.85, 0.55, 0.05))
            y = pages.y - 6
            for line in lines:
                y -= 13
                pages.text(MARGIN_X + 12, y + 2, line, "F1", 9.5, (0.45, 0.28, 0.0))
            pages.y -= height + 8
        elif kind == "rule":
            pages.y -= 4
            pages.line(MARGIN_X, pages.y, MARGIN_X + WIDTH, pages.y)
            pages.y -= 8
        elif kind == "stats":
            _stats(pages, block[1])
        elif kind == "table":
            _table(pages, block[1], block[2], block[3] if len(block) > 3 else None)
    return _assemble(pages, title, footer)


def _assemble(pages, title, footer):
    total = len(pages.pages)
    objects = []

    def add(payload):
        objects.append(payload)
        return len(objects)

    catalog = add(None)
    page_tree = add(None)
    fonts = {}
    for name, (base, _) in FONTS.items():
        fonts[name] = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>" % base.encode())
    font_dict = b"<< " + b" ".join(b"/%s %d 0 R" % (n.encode(), i) for n, i in fonts.items()) + b" >>"
    kids = []
    for number, ops in enumerate(pages.pages, 1):
        decorations = _Pages.__new__(_Pages)
        decorations.ops = []
        decorations.text(MARGIN_X, PAGE_H - 34, title, "F2", 8, MUTED)
        label = f"{number} / {total}"
        decorations.text(PAGE_W - MARGIN_X - _width(label, "F1", 8), 30, label, "F1", 8, MUTED)
        if footer:
            decorations.text(MARGIN_X, 30, footer[:120], "F1", 7.5, MUTED)
        decorations.line(MARGIN_X, PAGE_H - 40, PAGE_W - MARGIN_X, PAGE_H - 40, (0.88, 0.90, 0.93), 0.5)
        stream = zlib.compress(b"\n".join(decorations.ops + ops))
        content = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
        kids.append(add(b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font %s >> "
                        b"/Contents %d 0 R >>" % (page_tree, PAGE_W, PAGE_H, font_dict, content)))
    objects[page_tree - 1] = (b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids)
                              + b"] /Count %d >>" % len(kids))
    objects[catalog - 1] = b"<< /Type /Catalog /Pages %d 0 R >>" % page_tree
    stamp = datetime.now(timezone.utc).strftime("D:%Y%m%d%H%M%SZ").encode()
    info = add(b"<< /Title (" + _escape(title) + b") /Producer (Open Security Agent) /CreationDate (" + stamp + b") >>")
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for index, payload in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % index + payload + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % off for off in offsets)
    out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, catalog, info, xref)
    return bytes(out)


# --------------------------------------------------------------------------- markdown


def _inline(text):
    text = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"\1", text)
    text = re.sub(r"`([^`]+)`", r"\1", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    return text


def markdown_blocks(text):
    """Blocks for the markdown this toolkit writes: headings, paragraphs, bullets, tables, code, quotes."""
    blocks, lines, i = [], text.splitlines(), 0
    paragraph = []

    def flush():
        if paragraph:
            blocks.append(("p", _inline(" ".join(paragraph))))
            paragraph.clear()

    first_heading = True
    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            flush()
            code = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            blocks.append(("code", "\n".join(code)))
        elif re.match(r"^#{1,6}\s", stripped):
            flush()
            level = len(stripped) - len(stripped.lstrip("#"))
            heading = _inline(stripped[level:].strip())
            if level == 1 and first_heading:
                blocks.append(("title", heading))
            else:
                blocks.append(("h1" if level <= 2 else "h2", heading))
            first_heading = False
        elif stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{3,}", lines[i + 1]):
            flush()
            header = [_inline(c.strip()) for c in stripped.strip("|").split("|")]
            rows = []
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([_inline(c.strip()) for c in lines[i].strip().strip("|").split("|")])
                i += 1
            blocks.append(("table", header, rows, None))
            continue
        elif re.match(r"^\s*(?:[-*+]|\d+[.)])\s+", line):
            flush()
            item = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s+", "", line)
            item = re.sub(r"^\[[ xX~-]\]\s*", "", item)
            blocks.append(("bullet", _inline(item)))
        elif stripped.startswith(">"):
            flush()
            blocks.append(("warn", _inline(stripped.lstrip("> ").strip())))
        elif re.match(r"^-{3,}$|^\*{3,}$", stripped):
            flush()
            blocks.append(("rule",))
        elif not stripped:
            flush()
        else:
            paragraph.append(stripped)
        i += 1
    flush()
    return blocks


def from_markdown(text, *, title=None, footer=""):
    blocks = markdown_blocks(text)
    heading = title or next((b[1] for b in blocks if b[0] == "title"), "Report")
    return render(blocks, title=heading, footer=footer)
