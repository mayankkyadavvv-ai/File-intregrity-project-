"""Stage 2 verification tests: folder structure, path isolation, and constants."""

import unittest
from pathlib import Path

from src import config


class TestStage2ProjectStructure(unittest.TestCase):
    """Verify the Stage 2 directory layout and security configuration."""

    def test_required_directories_exist(self) -> None:
        required_dirs = (
            config.SRC_DIR,
            config.SCRIPTS_DIR,
            config.DATA_DIR,
            config.SAMPLE_FILES_DIR,
            config.REPORTS_DIR,
            config.TESTS_DIR,
            config.DOCS_DIR,
            config.BACKUPS_DIR,
        )
        for directory in required_dirs:
            with self.subTest(directory=str(directory)):
                self.assertTrue(
                    directory.is_dir(),
                    f"Expected project directory missing: {directory}",
                )

    def test_baseline_storage_isolated_from_sample_files(self) -> None:
        data_resolved = config.DATA_DIR.resolve()
        sample_resolved = config.SAMPLE_FILES_DIR.resolve()
        self.assertNotEqual(data_resolved, sample_resolved)
        self.assertFalse(
            data_resolved.is_relative_to(sample_resolved),
            "Baseline data directory must not reside inside sample_lab_files.",
        )
        self.assertEqual(config.BASELINES_FILE.parent.resolve(), data_resolved)
        self.assertEqual(config.HISTORY_FILE.parent.resolve(), data_resolved)

    def test_approved_sha256_algorithm_only(self) -> None:
        self.assertEqual(config.HASH_ALGORITHM, "SHA256")
        self.assertEqual(config.SHA256_HEX_LENGTH, 64)
        self.assertNotIn(config.HASH_ALGORITHM.upper(), {"MD5", "SHA1", "SHA-1"})

    def test_standard_status_messages_defined(self) -> None:
        self.assertEqual(config.STATUS_VERIFIED, "INTEGRITY VERIFIED: Hashes match.")
        self.assertEqual(config.STATUS_MODIFIED, "FILE MODIFIED: Hashes do not match.")
        self.assertEqual(
            config.STATUS_MISSING, "FILE MISSING: Original file cannot be found."
        )
        self.assertIn(config.CHANGE_EXPECTATION_EXPECTED, config.CHANGE_EXPECTATION_OPTIONS)
        self.assertIn(
            config.CHANGE_EXPECTATION_UNEXPECTED, config.CHANGE_EXPECTATION_OPTIONS
        )

    def test_ensure_directories_is_idempotent(self) -> None:
        config.ensure_directories()
        self.assertTrue(Path(config.DATA_DIR).is_dir())
        self.assertTrue(Path(config.REPORTS_DIR).is_dir())


if __name__ == "__main__":
    unittest.main()
