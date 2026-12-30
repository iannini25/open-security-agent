import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from open_security_agent.scope_walk import local_only, respect_gitignore, respecting, walk


class ScopeWalkTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        (self.root / ".git" / "info").mkdir(parents=True)
        (self.root / ".gitignore").write_text(
            "node_modules/\n.venv/\n__pycache__/\n", encoding="utf-8"
        )
        (self.root / ".git" / "info" / "exclude").write_text(
            "private/\n", encoding="utf-8"
        )

    def test_walk_prunes_ignored_dirs_and_caller_can_prune_defaults(self):
        for name in ("node_modules", ".venv", "__pycache__", ".git", "build"):
            (self.root / name).mkdir(exist_ok=True)
            (self.root / name / "marker").touch()
        visited = []
        for current, dirnames, _ in walk(self.root):
            visited.append(Path(current).relative_to(self.root).as_posix())
            dirnames[:] = [d for d in dirnames if d != ".git"]
        self.assertEqual(visited, [".", "build"])

    def test_local_only_skips_git_and_skip_dirs(self):
        for name in ("node_modules", ".venv", "__pycache__", ".git", "private"):
            (self.root / name).mkdir(exist_ok=True)
            (self.root / name / "marker").touch()
        result = local_only(self.root, skip_dirs={"node_modules"})
        self.assertEqual(result, {
            "count": 3,
            "paths": [".venv/", "__pycache__/", "private/"],
            "truncated": False,
        })

    def test_local_only_order_is_sorted_across_nested_directories(self):
        for directory in ("zdir/inner", "zdir/cache", "adir/cache", "adir/inner"):
            (self.root / directory).mkdir(parents=True)
        for name in ("zdir/inner/b.log", "zdir/inner/a.log", "adir/z.log", "adir/inner/y.log", "z.log", "a.log"):
            (self.root / name).touch()
        (self.root / ".gitignore").write_text("*.log\ncache/\n", encoding="utf-8")
        real_walk = os.walk

        def reversed_walk(top, **kwargs):
            for current, dirnames, filenames in real_walk(top, **kwargs):
                dirnames.sort(reverse=True)
                yield current, dirnames, sorted(filenames, reverse=True)

        expected = [
            "a.log", "z.log",
            "adir/cache/", "adir/z.log", "adir/inner/y.log",
            "zdir/cache/", "zdir/inner/a.log", "zdir/inner/b.log",
        ]
        self.assertEqual(local_only(self.root)["paths"], expected)
        with mock.patch("open_security_agent.scope_walk.os.walk", reversed_walk):
            self.assertEqual(local_only(self.root)["paths"], expected)

    def test_symlinked_directory_is_not_walked_or_reported(self):
        outside = Path(self._tmp.name) / "outside"
        outside.mkdir()
        (outside / "secret.log").touch()
        (self.root / "cache").mkdir()
        link = self.root / "linked"
        try:
            link.symlink_to(outside, target_is_directory=True)
            (self.root / "alias").symlink_to(self.root / "cache", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")
        (self.root / ".gitignore").write_text("*.log\ncache/\n", encoding="utf-8")
        rows = list(walk(self.root))
        self.assertIn("linked", rows[0][1])
        self.assertNotIn("linked", [Path(row[0]).relative_to(self.root).as_posix() for row in rows])
        self.assertEqual(local_only(self.root)["paths"], ["cache/"])

    def test_symlinked_gitignore_is_not_read(self):
        outside = Path(self._tmp.name) / "ignore"
        outside.write_text("*.log\n", encoding="utf-8")
        (self.root / ".gitignore").unlink()
        try:
            (self.root / ".gitignore").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available on this platform")
        (self.root / "kept.log").touch()
        self.assertIn("kept.log", list(walk(self.root))[0][2])

    def test_respect_gitignore_false_disables_pruning_and_restores_state(self):
        (self.root / "node_modules").mkdir()
        (self.root / "node_modules" / "module.js").touch()
        self.assertTrue(respecting())
        with respect_gitignore(False):
            self.assertFalse(respecting())
            self.assertIn("node_modules", list(walk(self.root))[0][1])
        self.assertTrue(respecting())
        self.assertNotIn("node_modules", list(walk(self.root))[0][1])

    def test_negated_rule_keeps_file(self):
        (self.root / ".gitignore").write_text("*.log\n!keep.log\n", encoding="utf-8")
        (self.root / "drop.log").touch()
        (self.root / "keep.log").touch()
        self.assertIn("keep.log", list(walk(self.root))[0][2])
        self.assertNotIn("drop.log", list(walk(self.root))[0][2])


if __name__ == "__main__":
    unittest.main()
