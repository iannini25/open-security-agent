import unittest

from open_security_agent import limits


class SourceFilesTests(unittest.TestCase):
    def test_none_means_the_default(self):
        self.assertEqual(limits.source_files(), limits.SOURCE_FILES)
        self.assertEqual(limits.source_files(None), limits.SOURCE_FILES)

    def test_default_is_itself_an_allowed_value(self):
        self.assertEqual(limits.source_files(limits.SOURCE_FILES), limits.SOURCE_FILES)

    def test_values_at_the_bounds_are_allowed(self):
        for value in (1, 2, limits.SOURCE_FILES_CEILING - 1, limits.SOURCE_FILES_CEILING):
            with self.subTest(value=value):
                self.assertEqual(limits.source_files(value), value)

    def test_values_outside_the_bounds_are_rejected(self):
        for value in (-1, 0, limits.SOURCE_FILES_CEILING + 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, f"between 1 and {limits.SOURCE_FILES_CEILING}$"):
                    limits.source_files(value)

    def test_values_that_are_not_integers_are_rejected(self):
        # bool is a subclass of int, so True would pass as 1 without its own check.
        for value in (True, False, 10.0, "10", [10]):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    limits.source_files(value)


class HintTests(unittest.TestCase):
    def test_label_names_the_limit(self):
        self.assertEqual(limits.files_label(3), "files>3")

    def test_no_hint_when_no_file_was_left_unread(self):
        for report in (
            {},
            {"files_scanned": 5, "files_skipped": None},
            {"files_scanned": 5, "files_skipped": {}},
            {"files_scanned": 5, "files_skipped": {"limit-reached": 0}},
            {"files_scanned": 5, "files_skipped": {"too-large": 2}},
        ):
            with self.subTest(report=report):
                self.assertIsNone(limits.hint(report))

    def test_hint_suggests_a_value_that_covers_every_file(self):
        report = {"files_scanned": 5, "files_skipped": {"limit-reached": 2, "too-large": 1}}
        self.assertEqual(
            limits.hint(report),
            "Read 5 files and left 2 unread. Rerun with --max-files 7 "
            f"(ceiling {limits.SOURCE_FILES_CEILING}) to cover the whole scope.",
        )

    def test_hint_uses_the_flag_of_the_caller(self):
        report = {"files_scanned": 5, "files_skipped": {"limit-reached": 2}}
        self.assertIn("Rerun with --max-source-files 7 ", limits.hint(report, "--max-source-files"))

    def test_hint_counts_from_zero_without_files_scanned(self):
        self.assertIn("Rerun with --max-files 2 ", limits.hint({"files_skipped": {"limit-reached": 2}}))


if __name__ == "__main__":
    unittest.main()
