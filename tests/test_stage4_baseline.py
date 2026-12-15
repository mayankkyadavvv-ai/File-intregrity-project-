"""Stage 4 verification tests: baseline creation, persistence, and overwrite protection."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from src import baseline_store


class TestStage4BaselineStore(unittest.TestCase):
    """Verify isolated JSON baseline creation, lookup, overwrite guard, and removal."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self._temp_dir.name)
        self.lab_dir = self.root / "lab_files"
        self.data_dir = self.root / "data"
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.store_file = self.data_dir / "baselines.json"
        self.store = baseline_store.BaselineStore(self.store_file)

    def tearDown(self) -> None:
        self._temp_dir.cleanup()

    def test_empty_store_before_first_save(self) -> None:
        self.assertEqual(self.store.count(), 0)
        self.assertEqual(self.store.list_baselines(), [])
        self.assertIsNone(self.store.get_baseline(self.lab_dir / "none.txt"))

    def test_create_and_reload_baseline_isolated_from_lab_file(self) -> None:
        sample = self.lab_dir / "lab_policy.txt"
        content = b"ABES Cybersecurity Lab Policy v1"
        sample.write_bytes(content)

        saved = self.store.create_baseline_for_file(
            sample, notes="Initial approved lab file"
        )
        expected_hash = hashlib.sha256(content).hexdigest().upper()

        self.assertEqual(saved.file_name, "lab_policy.txt")
        self.assertEqual(saved.sha256_hash, expected_hash)
        self.assertEqual(saved.algorithm, "SHA-256")
        self.assertEqual(saved.notes, "Initial approved lab file")
        self.assertTrue(self.store_file.is_file())
        self.assertNotEqual(sample.parent.resolve(), self.store_file.parent.resolve())

        # Reload from a fresh BaselineStore instance to prove JSON persistence
        reloaded_store = baseline_store.BaselineStore(self.store_file)
        fetched = reloaded_store.get_baseline(sample)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.sha256_hash, expected_hash)
        self.assertEqual(reloaded_store.count(), 1)

    def test_case_insensitive_path_lookup_on_windows(self) -> None:
        sample = self.lab_dir / "CaseTest.txt"
        sample.write_text("case test", encoding="utf-8")
        self.store.create_baseline_for_file(sample)

        alt_case_path = str(sample).upper()
        fetched = self.store.get_baseline(alt_case_path)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.file_name, "CaseTest.txt")

    def test_overwrite_protection_blocks_silent_replacement(self) -> None:
        sample = self.lab_dir / "config.ini"
        sample.write_text("mode=safe", encoding="utf-8")
        first = self.store.create_baseline_for_file(sample, notes="Original")

        sample.write_text("mode=changed", encoding="utf-8")
        with self.assertRaises(baseline_store.BaselineExistsError):
            self.store.create_baseline_for_file(sample, notes="Should fail")

        # Confirm original baseline stayed intact
        still_original = self.store.get_baseline(sample)
        self.assertIsNotNone(still_original)
        self.assertEqual(still_original.sha256_hash, first.sha256_hash)
        self.assertEqual(still_original.notes, "Original")

        # Explicit overwrite=True updates cleanly
        updated = self.store.create_baseline_for_file(
            sample, notes="Authorized update", overwrite=True
        )
        self.assertNotEqual(updated.sha256_hash, first.sha256_hash)
        self.assertEqual(updated.notes, "Authorized update")

    def test_remove_baseline_keeps_actual_user_file_intact(self) -> None:
        sample = self.lab_dir / "keep_me.txt"
        sample.write_text("Important user data", encoding="utf-8")
        self.store.create_baseline_for_file(sample)

        removed = self.store.remove_baseline(sample)
        self.assertTrue(removed)
        self.assertEqual(self.store.count(), 0)
        self.assertTrue(sample.is_file())
        self.assertEqual(sample.read_text(encoding="utf-8"), "Important user data")
        self.assertFalse(self.store.remove_baseline(sample))

    def test_cannot_monitor_baseline_store_itself(self) -> None:
        self.store_file.write_text(json.dumps({"records": {}}), encoding="utf-8")
        with self.assertRaises(baseline_store.BaselineError):
            self.store.create_baseline_for_file(self.store_file)

    def test_corrupted_json_raises_clear_error(self) -> None:
        self.store_file.write_text("{bad json", encoding="utf-8")
        with self.assertRaises(baseline_store.BaselineCorruptedError):
            self.store.list_baselines()


if __name__ == "__main__":
    unittest.main()
