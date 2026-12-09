"""Produce a review handoff from a coverage ledger and the original local evidence."""
import hashlib
import json
from collections import Counter

from . import assessment, coverage, review
from .finding import MAX_BYTES

NEXT = {
    "references-verified": "Have the reviewer check whether the cited observations support the control conclusion.",
    "evidence-gap": "Supply the exact artifact or correct the ledger pointer and repeat verification.",
    "pending": "Finish the declared review and record its evidence and outcome.",
    "not-reviewed": "Assign a reviewer and collect evidence or document an explicit scope decision.",
    "out-of-scope": "Confirm the recorded exclusion and assign responsibility for any residual risk.",
}


def policy_summary(pair, referenced):
    result = review.retest_manifests(*pair)
    rules = {}
    for change in result["changes"]:
        rule = change["id"].rsplit("/", 1)[-1]
        group = rules.setdefault(rule, Counter())
        if change["outcome"] == "corrected-declaration":
            group["corrected"] += 1
        if change["outcome"] == "not-comparable":
            group["not_comparable"] += 1
        if change["after"] in ("review", "unresolved"):
            group[change["after"]] += 1
    return {"method": result["method"], "checks_executed": result["checks_executed"],
            "before_sha256": result["before_sha256"], "after_sha256": result["after_sha256"],
            "referenced_in_ledger": {stage: result[stage + "_sha256"] in referenced for stage in ("before", "after")},
            "rules_requiring_followup_or_changed": {rule: dict(counts) for rule, counts in sorted(rules.items()) if counts},
            "basis": "Observed on the supplied manifest pair. An unmatched declaration requires manual comparison. "
                     "Runtime behavior and deployment revision require independent evidence."}


def assemble(ledger, artifacts, manifest_pair=None):
    if len(ledger) > MAX_BYTES:
        raise ValueError("Coverage ledger exceeds 8 MiB")
    source = json.loads(ledger, object_pairs_hook=assessment.unique_fields, parse_constant=assessment.invalid_constant)
    snapshot = coverage.assess(source)
    documents = assessment.evidence_documents(artifacts)
    declared = {row["id"]: (index, row) for index, row in enumerate(source["areas"])}
    areas = []
    counts = Counter()
    for summary in snapshot["areas"]:
        area = summary["id"]
        refs = []
        ledger_pointer = None
        if area in declared:
            index, declaration = declared[area]
            ledger_pointer = f"/areas/{index}"
            for i, ref in enumerate(declaration.get("evidence", [])):
                refs.append({"ledger_pointer": f"{ledger_pointer}/evidence/{i}", "sha256": ref["sha256"],
                             "state": assessment.reference_state(documents, ref)})
        state = summary["state"]
        if state == "reviewed":
            state = "references-verified" if all(r["state"] == "verified-reference" for r in refs) else "evidence-gap"
        areas.append({"id": area, "declared_state": summary["state"], "methods": summary["methods"],
                      "ledger_pointer": ledger_pointer, "references": refs, "state": state,
                      "next_action": NEXT[state]})
        counts[state] += 1
    report = {"schema": "open-security-agent/final-report@1", "revision": snapshot["revision"],
            "ledger_sha256": hashlib.sha256(ledger).hexdigest(), "counts": {key: counts[key] for key in NEXT},
            "areas": areas, "basis": "Counts refer to review areas. Verified references establish document identity "
            "and pointer existence. Control effectiveness and remediation require separate outcome evidence."}
    if manifest_pair is not None:
        referenced = {ref["sha256"] for item in areas for ref in item["references"]}
        report["manifest_retest"] = policy_summary(manifest_pair, referenced)
    return report


PT = {
    "title": "Entrega da avaliação de segurança", "revision": "Revisão", "ledger": "SHA-256 do ledger",
    "summary": "Resumo", "work": "Trabalho feito e próximas ações",
    "cols": ("Área", "Declarado", "Resultado da evidência", "Métodos", "Próxima ação"),
    "retest": "Reteste executado da política Kubernetes", "before": "Antes", "after": "Depois", "checks": "verificações",
    "cites": "O ledger cita os hashes de entrada: ",
    "retest_cols": ("Regra", "Corrigidas", "Revisar após o reteste", "Sem solução após o reteste", "Sem par"),
    "trace": "Rastro da evidência", "scope_decision": "decisão de escopo em",
    "states": {"references-verified": "referências verificadas", "evidence-gap": "lacuna de evidência", "pending": "pendente",
               "not-reviewed": "não revisado", "out-of-scope": "fora do escopo", "reviewed": "revisado",
               "verified-reference": "referência verificada", "missing-document": "documento ausente",
               "missing-pointer": "ponteiro ausente", "hash-mismatch": "hash diferente"},
    "next": {"references-verified": "O revisor confere se as observações citadas sustentam a conclusão sobre o controle.",
             "evidence-gap": "Fornecer o artefato exato ou corrigir o ponteiro no ledger e repetir a verificação.",
             "pending": "Concluir a revisão declarada e registrar a evidência e o resultado.",
             "not-reviewed": "Designar um revisor e coletar evidência, ou registrar uma decisão explícita de escopo.",
             "out-of-scope": "Confirmar a exclusão registrada e atribuir a responsabilidade pelo risco residual."},
    "basis": "As contagens se referem a áreas de revisão. Referências verificadas estabelecem a identidade do documento e "
             "a existência do ponteiro. A eficácia do controle e a correção exigem evidência de resultado à parte.",
    "retest_basis": "Observado no par de manifestos fornecido. Uma declaração sem par exige comparação manual. O "
                    "comportamento em execução e a revisão implantada exigem evidência independente.",
}


def markdown(report, lang="en"):
    pt = lang == "pt"

    def state(value):
        return PT["states"].get(value, value) if pt else value

    def nxt(area):
        return PT["next"].get(area["state"], area["next_action"]) if pt else area["next_action"]
    lines = ["# " + (PT["title"] if pt else "Security assessment handoff"), "",
             f"{PT['revision'] if pt else 'Revision'} `{report['revision']}`", "",
             f"{PT['ledger'] if pt else 'Ledger SHA-256'} `{report['ledger_sha256']}`", "",
             PT["basis"] if pt else report["basis"], "", "## " + (PT["summary"] if pt else "Summary"), ""]
    lines.extend(f"- {state(key)}: {count}" for key, count in report["counts"].items())
    cols = PT["cols"] if pt else ("Area", "Declared", "Evidence result", "Methods", "Next action")
    lines += ["", "## " + (PT["work"] if pt else "Work performed and remaining actions"), "",
              "| " + " | ".join(cols) + " |", "| --- | --- | --- | --- | --- |"]
    for area in report["areas"]:
        methods = ", ".join(area["methods"]) or "—"
        lines.append(f"| {area['id']} | {state(area['declared_state'])} | {state(area['state'])} | {methods} | {nxt(area)} |")
    if "manifest_retest" in report:
        run = report["manifest_retest"]
        rcols = PT["retest_cols"] if pt else ("Rule", "Corrected", "Requires review after retest", "Unresolved after retest", "Unmatched")
        checks = PT["checks"] if pt else "checks"
        lines += ["", "## " + (PT["retest"] if pt else "Executed Kubernetes policy retest"), "",
                  PT["retest_basis"] if pt else run["basis"], "",
                  f"- {PT['before'] if pt else 'Before'} `{run['before_sha256']}` ({run['checks_executed']['before']} {checks})",
                  f"- {PT['after'] if pt else 'After'} `{run['after_sha256']}` ({run['checks_executed']['after']} {checks})", "",
                  (PT["cites"] if pt else "Ledger cites the input hashes: ") + ", ".join(
                      f"{stage}={value}" for stage, value in run["referenced_in_ledger"].items()), "",
                  "| " + " | ".join(rcols) + " |", "| --- | --- | --- | --- | --- |"]
        for rule, counts in run["rules_requiring_followup_or_changed"].items():
            lines.append(f"| {rule} | {counts.get('corrected', 0)} | {counts.get('review', 0)} | "
                         f"{counts.get('unresolved', 0)} | {counts.get('not_comparable', 0)} |")
    lines += ["", "## " + (PT["trace"] if pt else "Evidence trace"), ""]
    for area in report["areas"]:
        if area["ledger_pointer"]:
            lines.append(f"- {area['id']} — {PT['scope_decision'] if pt else 'scope decision at'} `{area['ledger_pointer']}/reason`.")
        for ref in area["references"]:
            lines.append(f"  - `{ref['ledger_pointer']}` — {state(ref['state'])}, SHA-256 `{ref['sha256']}`.")
    return "\n".join(lines)
