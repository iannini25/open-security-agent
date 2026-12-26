import pytest

from analyzers.limits import (
    SOURCE_FILES,
    SOURCE_FILES_CEILING,
    source_files,
    files_label,
    hint,
)


# Tests for source_files()

def test_source_files_default():
    assert source_files() == SOURCE_FILES
    assert SOURCE_FILES == 50_000


def test_source_files_accepts_valid_values():
    assert source_files(1) == 1
    assert source_files(5_000) == 5_000
    assert source_files(SOURCE_FILES_CEILING) == SOURCE_FILES_CEILING


@pytest.mark.parametrize("value", [0, -1, SOURCE_FILES_CEILING + 1, True, False, 1.5, "5000"])
def test_source_files_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        source_files(value)


# Tests for files_label()

def test_files_label():
    assert files_label(50_000) == "files>50000"
    assert files_label(1_000_000) == "files>1000000"


# Tests for hint()

def test_hint_returns_none_when_no_files_were_skipped():
    assert hint({"files_scanned": 100}) is None


def test_hint_returns_none_when_limit_was_not_reached():
    report = {
        "files_scanned": 100,
        "files_skipped": {"other-reason": 5},
    }
    assert hint(report) is None


def test_hint_returns_none_when_zero_files_were_skipped():
    report = {
        "files_scanned": 100,
        "files_skipped": {"limit-reached": 0},
    }
    assert hint(report) is None


def test_hint_reports_unread_files():
    report = {
        "files_scanned": 100,
        "files_skipped": {"limit-reached": 25},
    }

    assert hint(report) == (
        "Read 100 files and left 25 unread. "
        "Rerun with --max-files 125 (ceiling 1000000) to cover the whole scope."
    )


def test_hint_accepts_custom_flag():
    report = {
        "files_scanned": 200,
        "files_skipped": {"limit-reached": 50},
    }

    assert hint(report, flag="--source-limit") == (
        "Read 200 files and left 50 unread. "
        "Rerun with --source-limit 250 (ceiling 1000000) to cover the whole scope."
    )


def test_hint_handles_missing_files_scanned():
    report = {
        "files_skipped": {"limit-reached": 10},
    }

    assert hint(report) == (
        "Read None files and left 10 unread. "
        "Rerun with --max-files 10 (ceiling 1000000) to cover the whole scope."
    )
