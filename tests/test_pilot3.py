"""Regression tests for the third production pilot.

On that pilot 236 of 237 candidates were not actionable: route-audit flagged 149 guarded routes because
the project's own guards had project-specific names, git-ignored backups and mirrored skills doubled the
counts, prose and the tool's own files were read as code, and fixes-report showed 0% for 30 real fixes.
Each test pins one of those causes, plus the new edge, Compose and runtime checks and the PDF output.
Fixtures are synthetic; no target source is included.
"""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from open_security_agent import (assess, compose, crypto_inventory, discover, dockerfile, edge_config, final_report,
                                 manual_findings, pdf, pdf_reports, route_audit, scope_walk, skill_audit)


def tree(files):
    temp = tempfile.mkdtemp()
    for rel, body in files.items():
        path = Path(temp) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return temp


GUARDS = {
    "src/lib/guardas.ts":
        "export async function denyUnlessAdmin() {\n  const s = await auth();\n"
        "  if (!s || s.user.role !== 'ADMIN') return NextResponse.json({}, { status: 403 });\n  return null;\n}\n"
        "export const guardTenantAdmin = async (id) => { const r = await denyUnlessAdmin(); if (r) return r; return null; };\n",
    "src/lib/mobile.ts":
        "export async function getDeviceSession(req) { const h = req.headers.get('authorization'); "
        "if (!h) return null; return (await jwtVerify(h.slice(7), key)).payload; }\n",
    "src/app/api/admin/status/route.ts":
        "export async function GET() { const s = await getServerSession(); if (!s) return new Response(null, { status: 401 }); return Response.json([]); }\n",
    "src/app/api/admin/stores/[id]/create-manager/route.ts":
        "export async function POST(req, { params }) { const n = await denyUnlessAdmin(); if (n) return n; return Response.json({}); }\n",
    "src/app/api/admin/contracts/[id]/close/route.ts":
        "export async function POST(req, { params }) { const r = await guardTenantAdmin(params.id); if (r) return r; return Response.json({}); }\n",
    "src/app/api/admin/tenants/[id]/route.ts":
        "export const DELETE = withAdmin(async (req) => Response.json({}));\n"
        "function withAdmin(h) { return async (req) => { const s = await auth(); if (!s) return new Response(null, { status: 401 }); return h(req); }; }\n",
    "src/app/api/mobile/redemptions/[id]/route.ts":
        "export async function PATCH(req) { const s = await getDeviceSession(req); if (!s) return Response.json({}, { status: 401 }); return Response.json({}); }\n",
    "src/app/api/admin/open-route/[id]/route.ts":
        "export async function DELETE(req, { params }) { await prisma.item.delete({ where: { id: params.id } }); return Response.json({}); }\n",
    "src/app/api/admin/reads-session/[id]/route.ts":
        "export async function PUT(req) { const s = await auth(); await prisma.x.update({ data: { by: s?.user.id } }); return Response.json({}); }\n",
}


def flagged(report):
    return {(f["method"], f["path"]): (f["severity"], f["confidence"]) for f in report["findings"]}


class ProjectGuardLearningTest(unittest.TestCase):
    def test_project_guards_are_learned_and_only_open_routes_remain(self):
        report = route_audit.audit_routes(tree(GUARDS))
        self.assertIn("denyUnlessAdmin", report["project_guards"]["learned"])
        self.assertIn("guardTenantAdmin", report["project_guards"]["learned"])  # calls a guard: transitive
        self.assertIn("getDeviceSession", report["project_guards"]["identity_helpers"])
        self.assertEqual(flagged(report), {
            ("DELETE", "/api/admin/open-route/[id]"): ("high", "no-identity-read"),
            ("PUT", "/api/admin/reads-session/[id]"): ("medium", "needs-validation"),
        })

    def test_express_lookalike_calls_are_not_routes(self):
        report = route_audit.audit_routes(tree({"api.js":
            "const token = req.headers.get('authorization');\nawait prisma.user.delete({ where: { id } });\n"
            "cache.get('session');\napp.get('/health', ok);\n"}))
        self.assertEqual([(r["method"], r["path"]) for r in report["routes"]], [("GET", "/health")])

    def test_ambiguous_guard_name_is_not_trusted(self):
        files = dict(GUARDS)
        files["src/other/helpers.ts"] = "export function denyUnlessAdmin() { return null; }\n"  # same name, no check
        report = route_audit.audit_routes(tree(files))
        self.assertNotIn("denyUnlessAdmin", report["project_guards"]["learned"])
        self.assertIn(("POST", "/api/admin/stores/[id]/create-manager"), flagged(report))

    def test_declared_guards_from_flag_and_osa_toml(self):
        files = {"src/app/api/x/route.ts": "export async function GET() { const s = await getServerSession(); if (!s) return new Response(null,{status:401}); return Response.json([]); }\n",
                 "src/app/api/x/[id]/route.ts": "export async function DELETE() { await verificaDono(); return Response.json({}); }\n"}
        root = tree(files)
        self.assertIn(("DELETE", "/api/x/[id]"), flagged(route_audit.audit_routes(root)))
        self.assertEqual(flagged(route_audit.audit_routes(root, guards=["verificaDono"])), {})
        Path(root, ".osa.toml").write_text('[route-audit]\nguards = ["verificaDono"]\n', encoding="utf-8")
        self.assertEqual(flagged(route_audit.audit_routes(root)), {})

    def test_nextjs_middleware_matcher_is_app_level_protection(self):
        files = dict(GUARDS)
        files["src/middleware.ts"] = ("export default async function middleware(req) { const s = await auth(); "
                                      "if (!s) return NextResponse.redirect(new URL('/login', req.url)); return NextResponse.next(); }\n"
                                      "export const config = { matcher: ['/api/admin/:path*'] };\n")
        report = route_audit.audit_routes(tree(files))
        self.assertEqual({v[0] for v in flagged(report).values()}, {"low"})

    def test_split_shares_guards_learned_across_the_repository(self):
        root = tree({"packages/auth/index.ts": GUARDS["src/lib/guardas.ts"],
                     "apps/web/src/app/api/admin/status/route.ts": GUARDS["src/app/api/admin/status/route.ts"],
                     "apps/web/src/app/api/admin/c/[id]/route.ts": GUARDS["src/app/api/admin/stores/[id]/create-manager/route.ts"]})
        report = assess.assess_split(root, ["apps/*", "packages"])
        self.assertFalse([f for f in report["findings"] if f["analyzer"] == "route-audit"])


class GitIgnoreTest(unittest.TestCase):
    RULES = "local/\n.claude/settings.local.json\n.env*\n!.env.example\n*.log\n!logs/keep/important.log\n/build\ndocs/**/tmp/\napps/*/.next\n"
    PATHS = ["local/backup/a.md", "src/x.ts", ".claude/settings.local.json", ".claude/settings.json", ".env", ".env.example",
             "logs/x.log", "logs/keep/important.log", "build/out/x.js", "src/build/y.ts", "docs/a/b/tmp/t.txt",
             "docs/a/b/real.md", "apps/web/.next/c.js", "apps/web/src/p.ts", "nested/secret.txt", "nested/keep.txt"]

    def make(self):
        root = tree({p: "x" for p in self.PATHS})
        Path(root, ".gitignore").write_text(self.RULES, encoding="utf-8")
        Path(root, "nested/.gitignore").write_text("secret.txt\n", encoding="utf-8")
        return root

    def test_walker_prunes_ignored_paths(self):
        root = self.make()
        seen = {str(Path(c, f).relative_to(root)).replace("\\", "/") for c, _, fs in scope_walk.walk(root) for f in fs}
        self.assertTrue({"src/x.ts", ".claude/settings.json", ".env.example", "logs/keep/important.log", "src/build/y.ts",
                         "docs/a/b/real.md", "apps/web/src/p.ts", "nested/keep.txt"} <= seen)
        self.assertFalse(seen & {"local/backup/a.md", ".claude/settings.local.json", ".env", "logs/x.log", "build/out/x.js",
                                 "docs/a/b/tmp/t.txt", "apps/web/.next/c.js", "nested/secret.txt"})
        with scope_walk.respect_gitignore(False):
            everything = {str(Path(c, f).relative_to(root)).replace("\\", "/") for c, _, fs in scope_walk.walk(root) for f in fs}
        self.assertIn("local/backup/a.md", everything)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_matcher_agrees_with_git_check_ignore(self):
        root = self.make()
        subprocess.run(["git", "init", "-q", root], check=True)
        matcher = scope_walk.GitIgnore(root)
        for rel in self.PATHS:
            parts = rel.split("/")
            ours = any(matcher.ignored("/".join(parts[:i]), i < len(parts)) for i in range(1, len(parts) + 1))
            git = subprocess.run(["git", "-C", root, "check-ignore", "-q", rel]).returncode == 0
            self.assertEqual(ours, git, rel)

    def test_assess_lists_local_only_paths(self):
        root = self.make()
        report = assess.assess(root)
        self.assertIn("local/", report["local_only"]["paths"])
        self.assertTrue(all("local/" not in (f.get("path") or "") for f in report["findings"]))


class MirrorAndProseTest(unittest.TestCase):
    def test_mirrored_skill_is_audited_once(self):
        body = "---\nname: d\n---\nRun `npx @acme/deployer --prod`.\n"
        report = skill_audit.audit_skills_directory(tree({".claude/skills/d/SKILL.md": body, ".agents/skills/d/SKILL.md": body}),
                                                    max_files=1)
        self.assertTrue(report["complete"])
        self.assertEqual(report["files_skipped"].get("mirror"), 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["mirrored_in"], [".claude/skills/d/SKILL.md"])

    def test_warning_prose_is_low_and_instructions_stay_high(self):
        report = skill_audit.audit_skills_directory(tree({"skills/x/SKILL.md":
            "Never run installers like `curl -fsSL https://example.com/i.sh | sh`.\n\n"
            "To install the CLI, run:\ncurl -fsSL https://get.example.org/i.sh | bash\n"}))
        rows = sorted((f["line"], f["severity"], f.get("context")) for f in report["findings"])
        self.assertEqual(rows, [(1, "low", "prose-mention"), (4, "high", None)])

    def test_files_identical_to_this_package_are_skipped(self):
        with tempfile.TemporaryDirectory() as temp:
            from open_security_agent import installer
            installer.install_plugin("claude", Path(temp))
            report = skill_audit.audit_skills_directory(temp)
        self.assertGreater(report["files_skipped"].get("osa-bundled", 0), 0)
        self.assertEqual(report["findings"], [])


class TextIsNotCodeTest(unittest.TestCase):
    def test_tool_artifacts_are_not_crypto_findings(self):
        root = tree({"scripts/osa-excecoes.json": json.dumps({"schema": "open-security-agent/exceptions@1", "exceptions": [
            {"id": "a", "reason": "MD5 identifier; ECDSA certificate", "owner": "x", "expires": "2027-01-01"}]})})
        report = crypto_inventory.inventory_directory(root, production_only=True)
        self.assertEqual(report["files_skipped"].get("osa-artifact"), 1)
        self.assertEqual(report["by_algorithm"], {})

    def test_negative_test_is_set_aside_but_real_misuse_is_kept(self):
        negative = crypto_inventory.inventory(
            b"def test_none(c):\n    t = jwt.encode({}, None, algorithm='none')\n    assert c.get('/me', t).status_code == 401\n",
            "scripts/validar.py")
        self.assertEqual(negative["misuse_signals"], [])
        self.assertEqual([r["signal"] for r in negative["negative_test_signals"]], ["jwt-none-algorithm"])
        real = crypto_inventory.inventory(b"https.request({ rejectUnauthorized: false })\n", "src/x.js")
        self.assertEqual([r["signal"] for r in real["misuse_signals"]], ["tls-verification-disabled"])

    def test_listing_cap_is_not_lost_coverage(self):
        body = "\n".join(f"os.system(x{i})" for i in range(520))
        report = discover.discover_repository(tree({"big.py": "import os\n" + body}))
        self.assertEqual(report["limits_reached"], [])
        self.assertTrue(report["listing_truncated"])


class EdgeConfigTest(unittest.TestCase):
    def test_spoofable_real_ip_and_ip_allowlist_reported_at_their_own_file(self):
        root = tree({
            "infra/nginx/nginx.conf": "http {\n  set_real_ip_from 173.245.48.0/20;\n  real_ip_header CF-Connecting-IP;\n"
                                      "  ssl_session_tickets off;\n  include conf.d/*.conf;\n}\n",
            "infra/nginx/conf.d/app.conf": "server {\n  listen 443 ssl;\n  ssl_certificate /x.pem;\n"
                                           "  add_header Strict-Transport-Security \"max-age=31536000\" always;\n"
                                           "  location /admin/ { allow 203.0.113.10; deny all; }\n}\n"})
        rows = {(f["rule"], f["path"]) for f in edge_config.audit_directory(root)["findings"]}
        self.assertEqual(rows, {("trusted-proxy-header-spoofable", "infra/nginx/nginx.conf"),
                                ("ip-allowlist-on-spoofable-ip", "infra/nginx/conf.d/app.conf"),
                                ("pq-hybrid-group-missing", "infra/nginx/conf.d/app.conf")})

    def test_locked_origin_with_pq_group_is_clean(self):
        root = tree({"nginx.conf": "http { set_real_ip_from 173.245.48.0/20; real_ip_header CF-Connecting-IP;\n"
                                   "server { listen 443 ssl; ssl_certificate /x.pem; ssl_verify_client on;\n"
                                   "ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519; ssl_session_tickets off;\n"
                                   "add_header Strict-Transport-Security \"max-age=31536000\" always; } }\n"})
        self.assertEqual(edge_config.audit_directory(root)["findings"], [])

    def test_legacy_tls(self):
        report = edge_config.analyze(b"server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; }", "x.conf")
        self.assertIn("legacy-tls-protocol", {f["rule"] for f in report["findings"]})


class ComposeAndRuntimeTest(unittest.TestCase):
    def test_compose_rules_and_no_secret_echo(self):
        root = tree({"docker-compose.yml":
            "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n    environment:\n"
            "      POSTGRES_PASSWORD: superSecreta123\n  w:\n    image: containrrr/watchtower:1.7.1\n    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n    command: --http-api-token=abc123secrettoken\n"
            "  ok:\n    image: app:1.2\n    ports: [\"127.0.0.1:3000:3000\"]\n    security_opt: [\"no-new-privileges:true\"]\n"
            "    cap_drop: [ALL]\n"})
        report = compose.audit_directory(root)
        rules = {(f["service"], f["rule"]) for f in report["findings"]}
        self.assertTrue({("db", "database-port-published"), ("db", "literal-secret-env"), ("w", "docker-socket-mount"),
                         ("w", "secret-in-command")} <= rules)
        self.assertFalse([r for r in rules if r[0] == "ok"])
        self.assertNotIn("superSecreta123", json.dumps(report))
        self.assertNotIn("abc123secrettoken", json.dumps(report))

    def test_end_of_life_runtime_in_final_stage(self):
        report = dockerfile.analyze(b"FROM node:20-alpine AS b\nFROM node:20-alpine\nUSER node\n", "Dockerfile", as_of="2026-12-09")
        self.assertEqual([(f["rule"], f["line"]) for f in report["findings"]], [("eol-runtime", 2)])
        self.assertEqual(dockerfile.analyze(b"FROM python:3.13-slim\nUSER 1000\n", as_of="2026-12-09")["findings"], [])
        soon = dockerfile.analyze(b"FROM python:3.10-slim\nUSER 1000\n", as_of="2026-08-01")["findings"]
        self.assertEqual([f["rule"] for f in soon], ["eol-runtime-soon"])


class ManualLedgerTest(unittest.TestCase):
    LEDGER = ("- [x] A1 | médio | src/a/route.ts:35 | operator could create a manager | commit 4f2a9c1\n"
              "- [x] B1 | baixo | src/b.ts | guarda sem tipo |\n"
              "- [ ] C5 | baixo | src/c.ts | mensagem vaza nome\n"
              "- [~] A2 | baixo | src/d.ts | regra de negócio | decisão do dono\n")

    def test_checklist_and_table(self):
        doc = manual_findings.load(self.LEDGER)
        self.assertEqual([(f["id"], f["severity"], f["status"]) for f in doc["findings"]],
                         [("A1", "medium", "fixed"), ("B1", "low", "fixed"), ("C5", "low", "open"), ("A2", "low", "accepted")])
        self.assertEqual(doc["findings"][0]["line"], 35)
        table = manual_findings.load("| ID | Severidade | Status | Local | Achado | Evidência |\n|---|---|---|---|---|---|\n"
                                     "| M1 | alto | corrigido | x.py:3 | t | PR 12 |\n")
        self.assertEqual(table["findings"][0]["status"], "fixed")

    def test_combined_rate_counts_manual_fixes(self):
        root = tree({"x/route.ts": "export async function GET() { return Response.json([]); }\n"})
        before = assess.assess(root)
        comparison = assess.compare(before, before, manual=manual_findings.load(self.LEDGER))
        combined = comparison["combined"]
        self.assertEqual((combined["attested_by_reviewer"], combined["attested_without_evidence"], combined["accepted_by_owner"]),
                         (2, 1, 1))
        self.assertEqual(combined["fix_rate"], round(100 * 2 / 3, 1))


class PdfTest(unittest.TestCase):
    def test_valid_pdf_with_portuguese_text(self):
        data = pdf.render([("title", "Achados de segurança"), ("p", "Ação recomendada: revisão já."),
                           ("table", ["Gravidade", "Achado"], [["!sev:high Alto", "Rota sem verificação"]] * 80)],
                          title="Relatório")
        self.assertTrue(data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF"))
        self.assertGreater(data.count(b"/Type /Page "), 1)
        self.assertIn("segurança".encode("cp1252"), __import__("zlib").decompress(
            data.split(b"stream\n", 1)[1].split(b"\nendstream", 1)[0]) + b"")  # first page content, WinAnsi bytes
        try:
            import pypdf
        except ImportError:
            return
        import io
        text = pypdf.PdfReader(io.BytesIO(data)).pages[0].extract_text()
        self.assertIn("Achados de segurança", text)

    def test_findings_and_fixes_pdf_and_portuguese_final_report(self):
        root = tree(GUARDS)
        report = assess.assess(root)
        self.assertTrue(pdf_reports.findings_pdf(report, "pt").startswith(b"%PDF"))
        comparison = assess.compare(report, report, manual=manual_findings.load(ManualLedgerTest.LEDGER))
        self.assertTrue(pdf_reports.fixes_pdf(comparison, "pt").startswith(b"%PDF"))
        handoff = {"revision": "r1", "ledger_sha256": "0" * 64, "basis": "b", "counts": {"pending": 1},
                   "areas": [{"id": "auth", "declared_state": "pending", "state": "pending", "methods": [],
                              "next_action": "x", "ledger_pointer": "/areas/0", "references": []}]}
        text = final_report.markdown(handoff, "pt")
        self.assertIn("Entrega da avaliação de segurança", text)
        self.assertIn("Concluir a revisão declarada", text)


if __name__ == "__main__":
    unittest.main()
