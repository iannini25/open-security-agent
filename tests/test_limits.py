
import unittest

from open_security_agent.limits import (
    SOURCE_FILES,
    SOURCE_FILES_CEILING,
    source_files,
    files_label,
    hint,
)


class TestSourceFiles(unittest.TestCase):
    def test_default_value(self):
        self.assertEqual(source_files(), SOURCE_FILES)
        self.assertEqual(SOURCE_FILES, 50_000)

    def test_valid_values(self):
        for value in (1, 5_000, SOURCE_FILES_CEILING):
            with self.subTest(value=value):
                self.assertEqual(source_files(value), value)

    def test_invalid_values(self):
        for value in (0, -1, SOURCE_FILES_CEILING + 1, True, False, 1.5, "5000"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    source_files(value)


class TestFilesLabel(unittest.TestCase):
    def test_files_label(self):
        self.assertEqual(files_label(50_000), "files>50000")
        self.assertEqual(files_label(1_000_000), "files>1000000")


class TestHint(unittest.TestCase):
    def test_no_skipped_files(self):
        self.assertIsNone(hint({"files_scanned": 100}))

    def test_other_skip_reason(self):
        report = {
            "files_scanned": 100,
            "files_skipped": {"other-reason": 5},
        }
        self.assertIsNone(hint(report))

    def test_zero_skipped_files(self):
        report = {
            "files_scanned": 100,
            "files_skipped": {"limit-reached": 0},
        }
        self.assertIsNone(hint(report))

    def test_reports_unread_files(self):
        report = {
            "files_scanned": 100,
            "files_skipped": {"limit-reached": 25},
        }
        self.assertEqual(
            hint(report),
            "Read 100 files and left 25 unread. "
            "Rerun with --max-files 125 (ceiling 1000000) to cover the whole scope.",
        )

    def test_custom_flag(self):
        report = {
            "files_scanned": 200,
            "files_skipped": {"limit-reached": 50},
        }
        self.assertEqual(
            hint(report, flag="--source-limit"),
            "Read 200 files and left 50 unread. "
            "Rerun with --source-limit 250 (ceiling 1000000) to cover the whole scope.",
        )

    def test_missing_files_scanned(self):
        report = {"files_skipped": {"limit-reached": 10}}
        self.assertEqual(
            hint(report),
            "Read None files and left 10 unread. "
            "Rerun with --max-files 10 (ceiling 1000000) to cover the whole scope.",
        )


if __name__ == "__main__":
    unittest.main()
