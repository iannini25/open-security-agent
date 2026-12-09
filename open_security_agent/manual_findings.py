"""Findings a reviewer confirmed by hand, in a form `fixes-report` can count.

On every pilot most real findings came from manual review guided by the method, outside what the
analyzers see. The fixes report compared analyzer findings only, so a review that fixed 30 issues
reported a 0% fix rate. A manual ledger closes that gap without pretending the tool verified the work:
reviewer-attested fixes are counted and labelled as attested, next to the analyzer-verified ones.

A ledger can be written as a markdown checklist, one finding per line:

    - [x] M1 | medium | src/app/api/admin/comercios/[id]/criar-gerente/route.ts:35 | LANCADOR can create a GERENTE | commit 4f2a9c1
    - [ ] M2 | low | nginx/nginx.conf | session tickets without key rotation
    - [~] M3 | low | src/app/api/x/route.ts | reenviar-convite has no role check | owner decision

`[x]` fixed, `[ ]` open, `[~]` or `[-]` accepted by the owner. Fields after the ID are severity,
location, title and evidence (a commit, PR, test name or note); severity and location may be left
empty. A markdown table with id / severity / status / location / title / evidence columns works too.
"""
import json
import re

SCHEMA = "open-security-agent/manual-findings@1"
MAX_ITEMS = 2000
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_WORDS = {"critical": "critical", "crítico": "critical", "critico": "critical", "high": "high", "alto": "high",
                  "medium": "medium", "médio": "medium", "medio": "medium", "low": "low", "baixo": "low",
                  "info": "info", "informativo": "info", "informational": "info"}
STATUSES = ("fixed", "open", "accepted", "wont-fix")
STATUS_WORDS = {"x": "fixed", "X": "fixed", " ": "open", "~": "accepted", "-": "accepted",
                "fixed": "fixed", "corrigido": "fixed", "feito": "fixed", "done": "fixed", "resolved": "fixed",
                "open": "open", "aberto": "open", "pendente": "open", "todo": "open",
                "accepted": "accepted", "aceito": "accepted", "risco aceito": "accepted", "decisão do dono": "accepted",
                "owner decision": "accepted", "wont-fix": "wont-fix", "won't fix": "wont-fix", "não corrigir": "wont-fix"}
CHECKLIST = re.compile(r"^\s*[-*+]\s*\[(?P<mark>[ xX~-])\]\s*(?P<rest>.+?)\s*$")
TABLE_HEADERS = {
    "id": ("id", "#", "código", "codigo"),
    "severity": ("severity", "severidade", "sev"),
    "status": ("status", "estado", "situação", "situacao"),
    "location": ("location", "local", "arquivo", "file", "path", "onde"),
    "title": ("title", "título", "titulo", "achado", "finding", "descrição", "descricao"),
    "evidence": ("evidence", "evidência", "evidencia", "prova", "commit", "teste"),
    "owner": ("owner", "dono", "responsável", "responsavel"),
}


def _severity(text):
    return SEVERITY_WORDS.get((text or "").strip().lower(), "unrated")


def _item(identifier, severity, status, location, title, evidence="", owner=""):
    identifier = (identifier or "").strip()[:64]
    if not identifier:
        raise ValueError("every manual finding needs an ID")
    path, line = (location or "").strip(), None
    match = re.match(r"^(.+?):(\d+)$", path)
    if match:
        path, line = match.group(1), int(match.group(2))
    return {"id": identifier, "severity": _severity(severity), "status": status,
            "path": path[:300] or None, "line": line, "title": (title or "").strip()[:300] or identifier,
            "evidence": (evidence or "").strip()[:300] or None, "owner": (owner or "").strip()[:120] or None}


def _split(row):
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def parse_markdown(text):
    items = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        match = CHECKLIST.match(line)
        if match:
            fields = _split(match.group("rest")) + [""] * 5
            identifier, severity, location, title, evidence = fields[:5]
            if _severity(severity) == "unrated" and severity and not location:
                # `- [x] M1 | title` style: no severity column
                title, severity = severity, ""
            items.append(_item(identifier, severity, STATUS_WORDS[match.group("mark")], location, title, evidence))
        elif line.strip().startswith("|") and index + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{3,}", lines[index + 1]):
            header = [cell.lower() for cell in _split(line)]
            columns = {}
            for key, names in TABLE_HEADERS.items():
                for position, cell in enumerate(header):
                    if cell in names:
                        columns[key] = position
                        break
            if "id" in columns and ("status" in columns or "title" in columns):
                index += 2
                while index < len(lines) and lines[index].strip().startswith("|"):
                    cells = _split(lines[index]) + [""] * len(header)

                    def cell(key):
                        return cells[columns[key]] if key in columns else ""
                    status = STATUS_WORDS.get(cell("status").strip().lower(), "open")
                    items.append(_item(cell("id"), cell("severity"), status, cell("location"), cell("title"),
                                       cell("evidence"), cell("owner")))
                    index += 1
                continue
        index += 1
        if len(items) > MAX_ITEMS:
            raise ValueError(f"at most {MAX_ITEMS} manual findings")
    seen = set()
    for item in items:
        if item["id"] in seen:
            raise ValueError(f"duplicate manual finding ID: {item['id']}")
        seen.add(item["id"])
    return {"schema": SCHEMA, "findings": items}


def load(raw):
    """A manual-findings@1 document from JSON bytes, or from a markdown checklist or table."""
    text = raw.decode("utf-8-sig", "replace") if isinstance(raw, bytes) else raw
    stripped = text.lstrip()
    if stripped.startswith("{"):
        data = json.loads(text)
        if data.get("schema") != SCHEMA:
            raise ValueError(f"expected {SCHEMA}")
        items = [_item(f.get("id"), f.get("severity"), f.get("status") if f.get("status") in STATUSES else "open",
                       f"{f.get('path') or ''}{':' + str(f['line']) if f.get('line') else ''}", f.get("title"),
                       f.get("evidence") or "", f.get("owner") or "") for f in data.get("findings", [])]
        return {"schema": SCHEMA, "findings": items}
    document = parse_markdown(text)
    if not document["findings"]:
        raise ValueError("no manual findings found: use `- [x] ID | severity | path:line | title | evidence` lines")
    return document


def summarize(document):
    items = document["findings"]
    counts = {status: sum(1 for f in items if f["status"] == status) for status in STATUSES}
    fixed = [f for f in items if f["status"] == "fixed"]
    return {
        "total": len(items),
        "counts": counts,
        "fixed_with_evidence": sum(1 for f in fixed if f["evidence"]),
        "fixed_without_evidence": sum(1 for f in fixed if not f["evidence"]),
        "by_severity": {s: {status: sum(1 for f in items if f["severity"] == s and f["status"] == status)
                            for status in STATUSES} for s in (*SEVERITIES, "unrated")
                        if any(f["severity"] == s for f in items)},
    }
