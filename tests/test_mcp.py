import importlib.util
from contextlib import asynccontextmanager
from importlib.metadata import version
import json
import sys
import unittest
from open_security_agent.catalog import ROOT


@asynccontextmanager
async def connect(server):
    if version("mcp").split(".")[0] == "1":
        from mcp import ClientSession
        from mcp.client.stdio import stdio_client
        async with stdio_client(server) as (read, write):
            async with ClientSession(read, write) as client:
                await client.initialize()
                yield client
    else:
        from mcp import Client
        async with Client(server, read_timeout_seconds=10) as client:
            yield client


@unittest.skipUnless(importlib.util.find_spec("mcp"),"install requirements-mcp.txt")
class ProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def test_protocol_roundtrip(self):
        from mcp import StdioServerParameters

        server = StdioServerParameters(command=sys.executable, args=[str(ROOT / "integrations/mcp_server.py")])
        async with connect(server) as client:
            resources=await client.list_resources()
            self.assertGreaterEqual(len(resources.resources),69)
            oracle=next(r for r in resources.resources if str(r.uri).endswith("/networking-oracle-listener"))
            page=await client.read_resource(str(oracle.uri))
            self.assertIn("Oracle",page.contents[0].text)
            result=await client.call_tool("find_notes",{"query":"Oracle listener","limit":1})
            self.assertFalse(getattr(result, "is_error", getattr(result, "isError", None)))
            self.assertIn("networking-oracle-listener",str(result.content))
            raw = (ROOT / "examples/scanner-exports/gitleaks.json").read_text()
            imported = await client.call_tool("scan", {"tool": "gitleaks", "report_json": raw})
            self.assertFalse(getattr(imported, "is_error", getattr(imported, "isError", None)))
            self.assertNotIn("fixture-value-never-export", str(imported.content))
            normalized = getattr(imported, "structured_content", getattr(imported, "structuredContent", None))
            self.assertEqual(normalized["findings"][0]["state"], "unresolved")
            checked = await client.call_tool("verify", {"report_json": json.dumps(normalized),
                                                        "original_json": raw})
            self.assertTrue(getattr(checked, "structured_content", getattr(checked, "structuredContent", None))["input_verified"])
            pip_raw = (ROOT / "examples/scanner-exports/pip-audit.json").read_text()
            pip_imported = await client.call_tool("scan", {"tool": "pip-audit", "report_json": pip_raw})
            self.assertFalse(getattr(pip_imported, "is_error", getattr(pip_imported, "isError", None)))
            self.assertNotIn("fixture-value-never-export", str(pip_imported.content))
            pip_normalized = getattr(pip_imported, "structured_content", getattr(pip_imported, "structuredContent", None))
            self.assertEqual(len(pip_normalized["findings"]), 2)
            self.assertEqual(pip_normalized["findings"][0]["component"], "PyPI:demo-package")
            npm_raw = (ROOT / "examples/scanner-exports/npm-audit.json").read_text()
            npm_imported = await client.call_tool("scan", {"tool": "npm-audit", "report_json": npm_raw})
            self.assertFalse(getattr(npm_imported, "is_error", getattr(npm_imported, "isError", None)))
            self.assertNotIn("fixture-value-never-export", str(npm_imported.content))
            npm_normalized = getattr(npm_imported, "structured_content", getattr(npm_imported, "structuredContent", None))
            self.assertEqual(len(npm_normalized["findings"]), 2)
            self.assertEqual({f["component"] for f in npm_normalized["findings"]}, {"npm:demo-pkg", "npm:@scope/demo-lib"})
            manifests = {stage + "_json": (ROOT / "examples" / stage / "pod.json").read_text()
                         for stage in ("before", "after")}
            retest = await client.call_tool("retest_manifests", manifests)
            policy = getattr(retest, "structured_content", getattr(retest, "structuredContent", None))
            self.assertEqual(policy["method"], "static-manifest")
            self.assertTrue(any(row["outcome"] == "corrected-declaration" for row in policy["changes"]))
            inventory = (ROOT / "examples/assessment-inventory.json").read_text()
            planned = await client.call_tool("assessment_plan", {"inventory_json": inventory})
            plan = getattr(planned, "structured_content", getattr(planned, "structuredContent", None))
            self.assertEqual(plan["mode"], "gray-box")
            self.assertEqual(plan["context"][0]["note"]["trust"], "reference-only")
            legacy = await client.read_resource("open-security-agent://notes/redes-oracle-listener")
            self.assertEqual(legacy.contents[0].text, page.contents[0].text)
            proof = await client.call_tool("verify_assessment", {"inventory_json": inventory, "artifacts_json": [
                (ROOT / "examples/assessment-artifact.json").read_text(),
            ]})
            proof_data = getattr(proof, "structured_content", getattr(proof, "structuredContent", None))
            self.assertEqual(proof_data["references"][0]["state"], "verified-reference")
            self.assertNotIn("different-tenant", str(proof.content))
            eve = (ROOT / "examples/telemetry/suricata.jsonl").read_text()
            result = await client.call_tool("telemetry_summary", {"source": "suricata", "export_jsonl": eve})
            alerts = getattr(result, "structured_content", getattr(result, "structuredContent", None))
            self.assertEqual(alerts["alerts"][0]["line"], 2)
            self.assertNotIn("192.0.2.20", str(result.content))
            context = await client.call_tool("retrieve_context", {
                "query": "How should we reconcile Wazuh and Suricata alert evidence?", "domain": "detection",
            })
            payload = getattr(context, "structured_content", getattr(context, "structuredContent", None))
            self.assertEqual(payload["mode"], "partial")
            self.assertEqual(payload["notes"][0]["id"], "detection-soc-telemetry-evidence")
            listed = await client.call_tool("crypto_inventory", {"source_text": "kex = ecdh-sha2-nistp256; hash = md5"})
            crypto = getattr(listed, "structured_content", getattr(listed, "structuredContent", None))
            self.assertEqual(crypto["by_class"], {"quantum-vulnerable": 1, "classically-weak": 1})
            cbom_out = await client.call_tool("crypto_inventory", {"source_text": "kex = X25519MLKEM768", "output": "cbom"})
            cbom_doc = getattr(cbom_out, "structured_content", getattr(cbom_out, "structuredContent", None))
            self.assertEqual(cbom_doc["bomFormat"], "CycloneDX")
            triaged = await client.call_tool("cbom_triage", {"cbom_json": json.dumps(cbom_doc)})
            self.assertEqual(getattr(triaged, "structured_content", getattr(triaged, "structuredContent", None))["by_class"],
                             {"hybrid-key-exchange": 1})
            hs = await client.call_tool("handshake_evidence", {
                "source": "openssl-sclient",
                "transcript_text": (ROOT / "examples/crypto/tls-handshake.txt").read_text(),
            })
            self.assertTrue(getattr(hs, "structured_content", getattr(hs, "structuredContent", None))["pqc_key_exchange_verified"])
            handoff = await client.call_tool("final_report", {
                "ledger_json": (ROOT / "examples/coverage-ledger.json").read_text(),
                "artifacts_json": [(ROOT / "examples/before/pod.json").read_text()],
            })
            handoff_data = getattr(handoff, "structured_content", getattr(handoff, "structuredContent", None))
            self.assertEqual(handoff_data["counts"]["references-verified"], 1)
            ra = await client.call_tool("route_audit", {"files": {
                "routes.js": "const app = require('express')();\napp.get('/api/items/:id', requireAuth, g);\napp.delete('/api/items/:id', d);\n"
            }})
            ra_data = getattr(ra, "structured_content", getattr(ra, "structuredContent", None))
            self.assertEqual(ra_data["high_confidence_count"], 1)
            tools=await client.list_tools()
            readme = (ROOT / "README.md").read_text(encoding="utf-8")
            self.assertIn(f"MCP server exposes {len(tools.tools)} tools", readme)
            self.assertEqual({t.name for t in tools.tools},{
                "final_report","find_notes","list_domains","scan","verify","compare","retest","coverage","retest_manifests",
                "review_cluster","retest_cluster",
                "assessment_plan","verify_assessment","telemetry_summary","retrieve_context","crypto_inventory",
                "compare_crypto_inventory","cbom_triage","handshake_evidence","x509_evidence",
                "validate_findings","sigma_check","soc_correlate","verify_workflow",
                "route_audit","taint_slice","assess_files","public_response_review","phase_summary","authz_replay_review","agent_config_review",
                "remediation_plan","host_evidence",
            })
