import tempfile
import unittest
from pathlib import Path

from open_security_agent import assessment, discover


def _write(root: Path, rel: str, content: str | bytes) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


class DiscoverRepositoryTests(unittest.TestCase):
    def _populate_synthetic_repo(self, root: Path, *, reverse_order: bool = False) -> None:
        files = [
            (
                "app/api.py",
                "from fastapi import FastAPI, Depends\n"
                "import subprocess\n\n"
                "app = FastAPI()\n\n"
                "@app.post('/run')\n"
                "def run_cmd(user=Depends(get_auth_user)):\n"
                "    return subprocess.run(['id'])\n",
            ),
            (
                "web/server.js",
                "const express = require('express');\n"
                "const axios = require('axios');\n"
                "const app = express();\n"
                "app.get('/proxy', (req, res) => axios.get(req.query.url));\n",
            ),
            (
                "Dockerfile",
                "FROM python:3.12-slim\nCOPY . /app\nCMD ['python', 'app/api.py']\n",
            ),
            (
                "docker-compose.yml",
                "services:\n  api:\n    build: .\n",
            ),
            (
                "k8s/deploy.yaml",
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n",
            ),
        ]
        if reverse_order:
            files = list(reversed(files))
        for rel, content in files:
            _write(root, rel, content)

    def test_synthetic_repository_inventory_and_classification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._populate_synthetic_repo(root)

            report = discover.discover_repository(root)

            self.assertEqual(report["schema"], discover.SCHEMA)
            self.assertTrue(report["complete"])
            self.assertEqual(report["limits_reached"], [])
            self.assertEqual(report["files_scanned"], 5)
            self.assertEqual(report["files_skipped"], {})

            for expected_stack in (
                "docker",
                "express",
                "fastapi",
                "javascript-typescript",
                "kubernetes",
                "python",
            ):
                self.assertIn(expected_stack, report["stacks"])

            self.assertEqual(report["entry_point_counts"], {"http-route": 2})
            self.assertEqual(
                report["sink_counts"],
                {"command-or-eval": 1, "outbound-http-ssrf": 1},
            )
            self.assertEqual(report["guard_counts"], {"auth-guard": 1})
            self.assertEqual(report["source_sink_files"], ["app/api.py", "web/server.js"])

            hypothesis_ids = {h["id"] for h in report["hypotheses"]}
            for expected_id in (
                "injection-source-to-sink",
                "ssrf-and-egress",
                "infra-and-containers",
                "ci-and-supply-chain",
                "pqc-and-cryptography",
            ):
                self.assertIn(expected_id, hypothesis_ids)
            self.assertIn("cybersec-discovery", report["recommended_skills"])

    def test_ignored_directories_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as clean_td, tempfile.TemporaryDirectory() as noisy_td:
            clean_root = Path(clean_td)
            noisy_root = Path(noisy_td)
            self._populate_synthetic_repo(clean_root)
            self._populate_synthetic_repo(noisy_root)

            # Populate ignored directories with files that would otherwise match stacks/entries/sinks.
            _write(
                noisy_root,
                ".git/hooks/pre-commit.py",
                "import subprocess\n@app.get('/git')\ndef f(): subprocess.run(['ls'])\n",
            )
            _write(
                noisy_root,
                "node_modules/pkg/index.js",
                "const express = require('express');\napp.post('/nm', () => eval('1'));\n",
            )
            _write(
                noisy_root,
                ".venv/lib/site.py",
                "from django.urls import path\nimport pickle\npickle.loads(b'')\n",
            )

            clean_report = discover.discover_repository(clean_root)
            noisy_report = discover.discover_repository(noisy_root)

            self.assertEqual(noisy_report, clean_report)
            self.assertNotIn("django", noisy_report["stacks"])
            self.assertEqual(noisy_report["files_scanned"], 5)

    def test_deterministic_output_across_runs_and_creation_order(self) -> None:
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            root1 = Path(td1)
            root2 = Path(td2)
            self._populate_synthetic_repo(root1, reverse_order=False)
            self._populate_synthetic_repo(root2, reverse_order=True)

            first = discover.discover_repository(root1)
            second = discover.discover_repository(root1)
            reordered = discover.discover_repository(root2)

            self.assertEqual(first, second)
            self.assertEqual(first, reordered)
            self.assertEqual(len(first["manifest_sha256"]), 64)

    def test_skips_test_doc_generated_and_binary_files_and_tracks_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write(root, "app/main.py", "def ok():\n    return 1\n")
            _write(root, "app/worker.py", "def work():\n    return 2\n")
            _write(root, "tests/test_main.py", "def test_ok():\n    assert True\n")
            _write(root, "README.md", "# Demo\n")
            _write(root, "pb/service.pb.go", "package pb\n")
            _write(root, "app/auto.py", "# Code generated by tool. DO NOT EDIT.\nX = 1\n")
            _write(root, "assets/logo.png", b"\x89PNG\r\n\x1a\n")
            _write(root, "app/raw.dat", b"abc\x00def")

            report = discover.discover_repository(root)
            self.assertEqual(report["files_scanned"], 2)
            self.assertEqual(report["files_skipped"].get("test-or-doc"), 2)
            self.assertEqual(report["files_skipped"].get("generated-or-data"), 2)
            self.assertEqual(report["files_skipped"].get("binary"), 2)
            self.assertTrue(report["complete"])

            limited = discover.discover_repository(root, max_files=1)
            self.assertFalse(limited["complete"])
            self.assertTrue(limited["truncated"]["files"])
            self.assertEqual(limited["limits_reached"], ["files>1"])
            self.assertEqual(limited["files_scanned"], 1)

    def test_invalid_scope_and_assessment_inventory_conversion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing = root / "does-not-exist"
            with self.assertRaises(ValueError):
                discover.discover_repository(missing)

            self._populate_synthetic_repo(root)
            report = discover.discover_repository(root)
            inv = discover.to_assessment_inventory(report, revision="abc1234", mode="white-box")
            self.assertEqual(inv["schema"], assessment.SCHEMA)
            self.assertEqual(inv["revision"], "abc1234")
            self.assertEqual(inv["mode"], "white-box")
            self.assertGreater(len(inv["surfaces"]), 0)

            with self.assertRaises(ValueError):
                discover.to_assessment_inventory({"schema": "wrong"})
            with self.assertRaises(ValueError):
                discover.to_assessment_inventory(report, revision="bad revision!")
            with self.assertRaises(ValueError):
                discover.to_assessment_inventory(report, mode="invalid-mode")


if __name__ == "__main__":
    unittest.main()
