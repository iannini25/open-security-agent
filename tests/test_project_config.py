"""Unit tests for open_security_agent.project_config loading and validation."""

import tempfile
import unittest
from pathlib import Path

from open_security_agent import project_config


class ProjectConfigLoadTests(unittest.TestCase):
    def test_missing_config_returns_empty_dict(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(project_config.load(tmp), {})

    def test_loads_valid_toml_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / project_config.NAME).write_text(
                '[route-audit]\n'
                'guards = ["requireOwner", "denyUnlessAdmin"]\n\n'
                '[stack]\n'
                'libraries = ["mongoose", "acme-odm=document-db"]\n\n'
                '[context]\n'
                'local_development = ["docker-compose.yml", "docker/dev/**"]\n',
                encoding="utf-8",
            )
            data = project_config.load(tmp)
            self.assertEqual(
                project_config.strings(data, "route-audit", "guards"),
                ["requireOwner", "denyUnlessAdmin"],
            )
            self.assertEqual(
                project_config.strings(data, "stack", "libraries"),
                ["mongoose", "acme-odm=document-db"],
            )
            self.assertEqual(
                project_config.strings(data, "context", "local_development"),
                ["docker-compose.yml", "docker/dev/**"],
            )

    def test_malformed_toml_and_invalid_utf8_return_empty_dict(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / project_config.NAME
            cfg.write_text("[route-audit\nguards = [unclosed", encoding="utf-8")
            self.assertEqual(project_config.load(tmp), {})

            cfg.write_bytes(b"\xff\xfe\x00invalid-utf8")
            self.assertEqual(project_config.load(tmp), {})

    def test_oversized_file_and_symlink_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / project_config.NAME
            cfg.write_text("# " + ("a" * (project_config.MAX_BYTES + 1)), encoding="utf-8")
            self.assertEqual(project_config.load(root), {})

            target = root / "real.toml"
            target.write_text('[route-audit]\nguards = ["ok"]\n', encoding="utf-8")
            cfg.unlink()
            cfg.symlink_to(target)
            self.assertEqual(project_config.load(root), {})


class ProjectConfigHelpersTests(unittest.TestCase):
    def test_strings_ignores_invalid_shapes_and_non_strings_and_caps_count(self):
        self.assertEqual(project_config.strings(None, "route-audit", "guards"), [])
        self.assertEqual(project_config.strings({"route-audit": "nope"}, "route-audit", "guards"), [])
        self.assertEqual(project_config.strings({"route-audit": {"guards": "single"}}, "route-audit", "guards"), [])

        data = {"route-audit": {"guards": ["  auth  ", "", "   ", 42, None, "admin"]}}
        self.assertEqual(project_config.strings(data, "route-audit", "guards"), ["auth", "admin"])

        many = [f"g{i}" for i in range(project_config.MAX_ITEMS + 25)]
        self.assertEqual(
            len(project_config.strings({"t": {"k": many}}, "t", "k")),
            project_config.MAX_ITEMS,
        )

    def test_split_names_flattens_commas_preserves_order_and_deduplicates(self):
        self.assertEqual(project_config.split_names(None), [])
        self.assertEqual(
            project_config.split_names([" a, b ", "b, c", "", "a, ,d"]),
            ["a", "b", "c", "d"],
        )

    def test_path_globs_keeps_safe_relative_patterns_only(self):
        result = project_config.path_globs([
            "docker-compose.yml",
            "/docker/dev/**/",
            "../secret.yml",
            "app/../other.yml",
            r"win\path.yml",
            "bad;char.yml",
            "pkg/@scope/file-[0-9]?.js",
        ])
        self.assertEqual(
            result,
            ["docker-compose.yml", "docker/dev/**", "pkg/@scope/file-[0-9]?.js"],
        )

    def test_matches_supports_exact_glob_bare_name_and_double_star_dir(self):
        globs = ["docker-compose.yml", "docker/dev/**", "config/*.env"]
        self.assertEqual(project_config.matches("docker-compose.yml", globs), "docker-compose.yml")
        self.assertEqual(project_config.matches("services/web/docker-compose.yml", globs), "docker-compose.yml")
        self.assertEqual(project_config.matches("docker/dev", globs), "docker/dev/**")
        self.assertEqual(project_config.matches("docker/dev/db/init.sql", globs), "docker/dev/**")
        self.assertEqual(project_config.matches("config/local.env", globs), "config/*.env")
        self.assertIsNone(project_config.matches("docker/prod/app.yml", globs))


if __name__ == "__main__":
    unittest.main()
