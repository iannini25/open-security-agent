"""Turn an assessment into a remediation plan the owner approves before any change is made.

The plan lists every finding the scan mapped, groups the work, says what the scan did not cover, and names
the delivery targets it detected (CI, containers, servers). It ends with an explicit approval request:
nothing is changed, pushed or deployed until the owner answers it, and each production step asks again.
"""
from pathlib import PurePosixPath

from . import html_reports, risk_exceptions

SEVERITY_ORDER = ("critical", "high", "medium", "low", "unrated")
MAX_LOCATIONS = 25

# Files that reveal how the software is delivered. The plan names them so the delivery step is concrete.
DELIVERY_MARKERS = (
    ("github-actions", lambda p: p.startswith(".github/workflows/")),
    ("gitlab-ci", lambda p: p == ".gitlab-ci.yml"),
    ("docker", lambda p: PurePosixPath(p).name.lower() in ("dockerfile", "containerfile") or p.lower().endswith(".dockerfile")),
    ("docker-compose", lambda p: PurePosixPath(p).name.lower().startswith(("docker-compose", "compose."))),
    ("kubernetes-or-helm", lambda p: "/charts/" in f"/{p}" or PurePosixPath(p).name == "Chart.yaml" or "/k8s/" in f"/{p}"),
    ("terraform", lambda p: p.endswith((".tf", ".hcl"))),
    ("ansible", lambda p: "/ansible/" in f"/{p}" or PurePosixPath(p).name in ("playbook.yml", "site.yml")),
    ("vercel", lambda p: PurePosixPath(p).name == "vercel.json"),
    ("netlify", lambda p: PurePosixPath(p).name == "netlify.toml"),
    ("fly-io", lambda p: PurePosixPath(p).name == "fly.toml"),
    ("nginx", lambda p: "nginx" in p.lower() and p.endswith((".conf", ".template"))),
    ("deploy-scripts", lambda p: "deploy" in PurePosixPath(p).name.lower() and p.endswith((".sh", ".ps1", ".py", ".yml", ".yaml"))),
)

TEXT = {
    "en": {
        "title": "Security assessment and remediation plan", "target": "Software", "revision": "Revision",
        "generated": "Generated", "summary": "Summary", "actionable": "actionable findings", "planning": "planning items",
        "accepted": "accepted risks", "files": "files analysed", "complete": "Scan complete",
        "incomplete": "Scan incomplete. Limits reached", "incomplete_hint": "Fixes in these analyzers cannot be confirmed later. Raise the limit or use `assess --split`.",
        "mapped": "What was mapped", "stacks": "Stacks", "parts": "Parts", "analyzers": "Analyzers",
        "not_covered": "What this scan does not cover",
        "local_only": "Local files ignored by git, not analysed ({n})",
        "guards_hint": "If the project authorizes through its own helper that was not recognised, rerun with `--guards name1,name2` (or list them under `[route-audit] guards` in `.osa.toml`).",
        "not_covered_list": ["Business logic and authorization per object (IDOR), which need a reviewer or an authorization replay.",
                             "The running production system: host hardening, cron jobs, backups, data retention and logs. Use `host-evidence` on read-only command output.",
                             "Privacy and data-protection duties (LGPD, GDPR) beyond the code patterns above."],
        "findings": "Findings to fix", "how": "How to fix", "where": "Where", "more": "and {n} more",
        "planning_title": "Planning items (no change required now)", "accepted_title": "Accepted risks",
        "delivery": "How the fix will be delivered",
        "delivery_found": "Detected delivery targets", "delivery_none": "No CI, container or server configuration was detected; delivery will be a commit or pull request only.",
        "steps": "Plan",
        "steps_list": ["Fix the findings above in order of severity, one group at a time, with a regression test for each behaviour change.",
                       "Run the project's own test suite and linters.",
                       "Run `assess` again and `fixes-report` against this assessment; a fix counts only when its file changed and the finding is gone.",
                       "Commit on a branch and open a pull request.",
                       "Deploy through the targets detected above. Every production step (deploy, server change, migration, secret rotation) is shown first and runs only after a separate approval."],
        "approval": "Approval", "approval_text": "Nothing has been changed yet. Reply **approve** (or *pode seguir*) to start the plan, or name the findings to skip or accept as risk.",
        "none": "No actionable findings.",
    },
    "pt": {
        "title": "Avaliação de segurança e plano de correção", "target": "Software", "revision": "Revisão",
        "generated": "Gerado em", "summary": "Resumo", "actionable": "achados para corrigir", "planning": "itens de planejamento",
        "accepted": "riscos aceitos", "files": "arquivos analisados", "complete": "Varredura completa",
        "incomplete": "Varredura incompleta. Limites atingidos", "incomplete_hint": "Correções nesses analisadores não poderão ser confirmadas depois. Aumente o limite ou use `assess --split`.",
        "mapped": "O que foi mapeado", "stacks": "Tecnologias", "parts": "Partes", "analyzers": "Analisadores",
        "not_covered": "O que esta varredura não cobre",
        "local_only": "Arquivos locais ignorados pelo git, não analisados ({n})",
        "guards_hint": "Se o projeto autoriza por uma função própria que não foi reconhecida, rode de novo com `--guards nome1,nome2` (ou liste em `[route-audit] guards` no `.osa.toml`).",
        "not_covered_list": ["Lógica de negócio e autorização por objeto (IDOR), que precisam de um revisor ou de um replay de autorização.",
                             "O sistema em produção: endurecimento do servidor, cron, backups, retenção de dados e logs. Use `host-evidence` sobre a saída de comandos somente leitura.",
                             "Deveres de privacidade e proteção de dados (LGPD, GDPR) além dos padrões de código acima."],
        "findings": "Achados para corrigir", "how": "Como corrigir", "where": "Onde", "more": "e mais {n}",
        "planning_title": "Itens de planejamento (sem mudança agora)", "accepted_title": "Riscos aceitos",
        "delivery": "Como a correção será entregue",
        "delivery_found": "Destinos de entrega detectados", "delivery_none": "Nenhuma configuração de CI, contêiner ou servidor foi detectada; a entrega será só commit ou pull request.",
        "steps": "Plano",
        "steps_list": ["Corrigir os achados acima por ordem de gravidade, um grupo por vez, com teste de regressão para cada mudança de comportamento.",
                       "Rodar a suíte de testes e os linters do próprio projeto.",
                       "Rodar `assess` de novo e `fixes-report` contra esta avaliação; uma correção só conta quando o arquivo mudou e o achado sumiu.",
                       "Fazer commit num branch e abrir um pull request.",
                       "Publicar pelos destinos detectados acima. Cada passo em produção (deploy, mudança no servidor, migration, troca de segredo) é mostrado antes e só roda depois de uma aprovação própria."],
        "approval": "Aprovação", "approval_text": "Nada foi alterado ainda. Responda **pode seguir** para iniciar o plano, ou diga quais achados pular ou aceitar como risco.",
        "none": "Nenhum achado para corrigir.",
    },
}


def delivery_targets(files):
    found = {}
    for path in files:
        for label, test in DELIVERY_MARKERS:
            if test(path):
                found.setdefault(label, []).append(path)
                break
    return {label: sorted(paths)[:5] for label, paths in sorted(found.items())}


def _location(f):
    if not f.get("path"):
        return f.get("subject") or "-"
    return f"`{f['path']}:{f['line']}`" if f.get("line") else f"`{f['path']}`"


def plan_markdown(report, lang="en"):
    """Markdown plan: every finding, the work grouped by severity and type, delivery targets, and the approval ask."""
    t = TEXT["pt" if lang == "pt" else "en"]
    labels = html_reports.TEXT["pt" if lang == "pt" else "en"]["sev"]

    def sev_label(severity):
        return labels.get(severity, severity).lower()
    findings = report["findings"]
    actionable = [f for f in findings if f["severity"] != "info" and not risk_exceptions.accepted(f)]
    planning = [f for f in findings if f["severity"] == "info"]
    accepted = [f for f in findings if f["severity"] != "info" and risk_exceptions.accepted(f)]
    target = report["target"]
    out = [f"# {t['title']}", "",
           f"- **{t['target']}:** {target['name']}" + (f" · {t['revision']}: `{target['revision']}`" if target.get("revision") else ""),
           f"- **{t['generated']}:** {report['generated_at']} · open-security-agent {report.get('tool_version', '')}", ""]
    out += [f"## {t['summary']}", "",
            f"- **{len(actionable)}** {t['actionable']} ("
            + ", ".join(f"{sum(1 for f in actionable if f['severity'] == s)} {sev_label(s)}" for s in SEVERITY_ORDER
                        if any(f["severity"] == s for f in actionable)) + ")" if actionable else f"- {t['none']}",
            f"- **{len(planning)}** {t['planning']} · **{len(accepted)}** {t['accepted']} · **{len(report.get('files', {}))}** {t['files']}"]
    if report.get("complete", True):
        out.append(f"- {t['complete']}.")
    else:
        out.append(f"- **{t['incomplete']}:** {'; '.join(report.get('limits_reached') or [])}. {t['incomplete_hint']}")
    out += ["", f"## {t['mapped']}", "",
            f"- **{t['stacks']}:** {', '.join(target.get('stacks') or []) or '-'}"]
    if target.get("parts"):
        out.append(f"- **{t['parts']}:** {', '.join(target['parts'])}")
    names = sorted({a["analyzer"] for a in report.get("analyzers", [])})
    out += [f"- **{t['analyzers']}:** {', '.join(names)}", "", f"## {t['not_covered']}", ""]
    out += [f"- {line}" for line in t["not_covered_list"]]
    local = report.get("local_only") or {}
    if local.get("count"):
        out += ["", f"**{t['local_only'].format(n=local['count'])}:** " + ", ".join(f"`{p}`" for p in local["paths"][:30])
                + (" …" if local["count"] > 30 else "")]

    out += ["", f"## {t['findings']}", ""]
    if not actionable:
        out.append(t["none"])
    step = 0
    for severity in SEVERITY_ORDER:
        groups = {}
        for f in actionable:
            if f["severity"] == severity:
                groups.setdefault(f["category"], []).append(f)
        for category, items in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            step += 1
            name, meaning, how = html_reports._entry(category, "pt" if lang == "pt" else "en")
            out += [f"### {step}. {name} · {sev_label(severity)} · {len(items)}", ""]
            if meaning:
                out.append(meaning)
            if how:
                out += ["", f"**{t['how']}:** {how}"]
            out += ["", f"**{t['where']}:**"]
            # Several flows into the same line are one place to fix; list the place once with every ID.
            places = {}
            for f in items:
                places.setdefault((f.get("path"), f.get("line"), f.get("subject")), []).append(f)
            for (path, line, subject), group in list(places.items())[:MAX_LOCATIONS]:
                first = group[0]
                # Item guidance is written in English; a plan in another language keeps the translated advice above.
                guidance = (first.get("detail") or {}).get("guidance") if lang == "en" else None
                ids = ", ".join(f"`{f['id']}`" for f in group)
                out.append(f"- {_location(first)}" + (f" ({subject})" if subject and path else "")
                           + (f": {guidance}" if guidance else "") + f" · id {ids}")
            if len(places) > MAX_LOCATIONS:
                out.append(f"- {t['more'].format(n=len(places) - MAX_LOCATIONS)}")
            if category == "missing-auth-guard":
                out += ["", t["guards_hint"]]
            out.append("")
    if planning:
        out += [f"## {t['planning_title']}", ""]
        counts = {}
        for f in planning:
            counts[f["category"]] = counts.get(f["category"], 0) + 1
        out += [f"- {html_reports._entry(c, 'pt' if lang == 'pt' else 'en')[0]}: {n}" for c, n in sorted(counts.items())]
        out.append("")
    if accepted:
        out += [f"## {t['accepted_title']}", ""]
        out += [f"- {_location(f)} · {f['category']} · id `{f['id']}`" for f in accepted]
        out.append("")
    targets = delivery_targets(report.get("files", {}))
    out += [f"## {t['delivery']}", ""]
    if targets:
        out.append(f"{t['delivery_found']}:")
        out += [f"- **{label}:** " + ", ".join(f"`{p}`" for p in paths) for label, paths in targets.items()]
    else:
        out.append(t["delivery_none"])
    out += ["", f"## {t['steps']}", ""]
    out += [f"{i}. {line}" for i, line in enumerate(t["steps_list"], 1)]
    out += ["", f"## {t['approval']}", "", t["approval_text"], ""]
    return "\n".join(out)
