"""Stage 5 verification tests: normal, modified, missing, unreadable, and batch checks."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src import baseline_store, config, hasher, verifier


class TestStage5Verifier(unittest.TestCase):
    """Verify hash comparison outcomes and graceful error handling."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self._temp_dir.name)
        self.lab_dir = self.root / "lab_files"
        self.data_dir = self.root / "data"
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        self.engine = verifier.IntegrityVerifier(self.store)

    def tearDown(self) -> None:
        self._temp_dir.cleanup()

    def test_verify_normal_unchanged_file(self) -> None:
        sample = self.lab_dir / "normal_lab.txt"
        sample.write_text("Original trusted lab file content.", encoding="utf-8")
        baseline = self.store.create_baseline_for_file(sample)

        result = self.engine.verify_file(sample)
        self.assertEqual(result.status, config.STATUS_VERIFIED)
        self.assertTrue(result.is_verified)
        self.assertFalse(result.is_modified)
        self.assertFalse(result.is_missing)
        self.assertFalse(result.is_error)
        self.assertEqual(result.original_hash, baseline.sha256_hash)
        self.assertEqual(result.current_hash, baseline.sha256_hash)
        self.assertEqual(result.change_expectation, config.CHANGE_EXPECTATION_NONE)
        self.assertIn("INTEGRITY VERIFIED", result.conclusion)

    def test_verify_modified_file_unexpected_default(self) -> None:
        sample = self.lab_dir / "config_lab.txt"
        sample.write_text("allow_guest=false", encoding="utf-8")
        baseline = self.store.create_baseline_for_file(sample)

        # Modify file contents after baseline was recorded
        sample.write_text("allow_guest=true", encoding="utf-8")

        result = self.engine.verify_file(sample)
        self.assertEqual(result.status, config.STATUS_MODIFIED)
        self.assertFalse(result.is_verified)
        self.assertTrue(result.is_modified)
        self.assertNotEqual(result.original_hash, result.current_hash)
        self.assertEqual(baseline.sha256_hash, result.original_hash)
        self.assertEqual(result.change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED)
        self.assertIn("not who made the change", result.conclusion.lower())

    def test_verify_modified_file_documented_as_expected(self) -> None:
        sample = self.lab_dir / "release_notes.txt"
        sample.write_text("Version 1.0", encoding="utf-8")
        self.store.create_baseline_for_file(sample)

        sample.write_text("Version 1.1", encoding="utf-8")
        result = self.engine.verify_file(
            sample,
            change_expectation=config.CHANGE_EXPECTATION_EXPECTED,
            explanation="Approved patch update during lab exercise.",
        )
        self.assertEqual(result.status, config.STATUS_MODIFIED)
        self.assertTrue(result.is_modified)
        self.assertEqual(result.change_expectation, config.CHANGE_EXPECTATION_EXPECTED)
        self.assertIn("Approved patch update", result.explanation)
        self.assertIn("Expected Change", result.conclusion)

    def test_verify_missing_moved_or_deleted_file(self) -> None:
        sample = self.lab_dir / "moved_file.txt"
        sample.write_text("Temporary file for Demo 3.", encoding="utf-8")
        baseline = self.store.create_baseline_for_file(sample)

        # Simulate moving/renaming the monitored file
        moved_target = self.lab_dir / "moved_file_renamed.txt"
        sample.rename(moved_target)

        result = self.engine.verify_file(sample)
        self.assertEqual(result.status, config.STATUS_MISSING)
        self.assertTrue(result.is_missing)
        self.assertFalse(result.is_verified)
        self.assertEqual(result.original_hash, baseline.sha256_hash)
        self.assertEqual(result.current_hash, "N/A (File Missing)")
        self.assertIsNone(result.current_size_bytes)
        self.assertIn("FILE MISSING", result.conclusion)

    def test_verify_unreadable_file_returns_graceful_error(self) -> None:
        sample = self.lab_dir / "locked_file.txt"
        sample.write_text("Protected content", encoding="utf-8")
        self.store.create_baseline_for_file(sample)

        with mock.patch(
            "src.hasher.compute_sha256",
            side_effect=hasher.MonitoredFileAccessError("Access is denied."),
        ):
            result = self.engine.verify_file(sample)

        self.assertEqual(result.status, config.STATUS_ERROR)
        self.assertTrue(result.is_error)
        self.assertEqual(result.current_hash, "N/A (Read Error)")
        self.assertIn("Access is denied", result.explanation)

    def test_verify_without_baseline_raises_clear_error(self) -> None:
        untracked = self.lab_dir / "untracked.txt"
        untracked.write_text("No baseline recorded", encoding="utf-8")

        with self.assertRaises(verifier.NoBaselineFoundError):
            self.engine.verify_file(untracked)

    def test_verify_all_mixed_states(self) -> None:
        f_ok = self.lab_dir / "a_ok.txt"
        f_mod = self.lab_dir / "b_mod.txt"
        f_miss = self.lab_dir / "c_miss.txt"

        f_ok.write_text("unchanged", encoding="utf-8")
        f_mod.write_text("before", encoding="utf-8")
        f_miss.write_text("to be removed", encoding="utf-8")

        self.store.create_baseline_for_file(f_ok)
        self.store.create_baseline_for_file(f_mod)
        self.store.create_baseline_for_file(f_miss)

        f_mod.write_text("after", encoding="utf-8")
        f_miss.unlink()

        results = self.engine.verify_all()
        self.assertEqual(len(results), 3)
        by_name = {r.file_name: r for r in results}
        self.assertEqual(by_name["a_ok.txt"].status, config.STATUS_VERIFIED)
        self.assertEqual(by_name["b_mod.txt"].status, config.STATUS_MODIFIED)
        self.assertEqual(by_name["c_miss.txt"].status, config.STATUS_MISSING)

    def test_compare_hashes_case_insensitive_constant_time(self) -> None:
        digest = "A" * 64
        self.assertTrue(verifier.compare_hashes(digest, digest.lower()))
        self.assertFalse(verifier.compare_hashes(digest, "B" * 64))


if __name__ == "__main__":
    unittest.main()
