import unittest

from open_security_agent.limits import (
    SOURCE_FILES,
    SOURCE_FILES_CEILING,
    source_files,
    files_label,
    hint,
)


class SourceFilesTests(unittest.TestCase):
    def test_default_value(self):
        self.assertEqual(source_files(), SOURCE_FILES)

    def test_accepts_boundaries(self):
        self.assertEqual(source_files(1), 1)
        self.assertEqual(
            source_files(SOURCE_FILES_CEILING),
            SOURCE_FILES_CEILING,
        )

    def test_accepts_value_within_range(self):
        self.assertEqual(source_files(500), 500)

    def test_rejects_values_outside_range(self):
        for value in (0, -1, SOURCE_FILES_CEILING + 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    source_files(value)

    def test_rejects_non_integer_values(self):
        for value in (True, False, 1.5, "100"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    source_files(value)


class FilesLabelTests(unittest.TestCase):
    def test_formats_limit_label(self):
        self.assertEqual(files_label(500), "files>500")


class HintTests(unittest.TestCase):
    def test_returns_none_when_no_files_were_left_unread(self):
        self.assertIsNone(
            hint({"files_scanned": 10, "files_skipped": {}})
        )

    def test_returns_none_when_limit_count_is_zero(self):
        report = {
            "files_scanned": 10,
            "files_skipped": {"limit-reached": 0},
        }
        self.assertIsNone(hint(report))

    def test_reports_unread_files_and_rerun_command(self):
        report = {
            "files_scanned": 10,
            "files_skipped": {"limit-reached": 5},
        }
        expected = (
            "Read 10 files and left 5 unread. Rerun with --max-files 15 "
            f"(ceiling {SOURCE_FILES_CEILING}) to cover the whole scope."
        )
        self.assertEqual(hint(report), expected)

    def test_supports_custom_flag(self):
        report = {
            "files_scanned": 4,
            "files_skipped": {"limit-reached": 2},
        }
        self.assertIn(
            "--custom-limit 6",
            hint(report, flag="--custom-limit"),
        )


if __name__ == "__main__":
    unittest.main()
