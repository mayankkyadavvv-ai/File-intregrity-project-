"""Stage 3 verification tests: PowerShell Get-FileHash SHA-256 engine."""

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from src import config, hasher


class TestStage3Hasher(unittest.TestCase):
    """Verify authentic SHA-256 hashing via Windows PowerShell Get-FileHash."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self._temp_dir.name)

    def tearDown(self) -> None:
        self._temp_dir.cleanup()

    def test_known_nist_sha256_vector_abc(self) -> None:
        sample = self.temp_path / "abc.txt"
        sample.write_bytes(b"abc")

        result = hasher.compute_sha256(sample)
        expected = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"

        self.assertEqual(result.sha256_hash, expected)
        self.assertEqual(len(result.sha256_hash), 64)
        self.assertEqual(result.algorithm, "SHA-256")
        self.assertEqual(result.utility, config.PRIMARY_HASHING_UTILITY)
        self.assertEqual(result.metadata.file_name, "abc.txt")
        self.assertEqual(result.metadata.file_size_bytes, 3)

    def test_empty_zero_byte_file(self) -> None:
        empty_file = self.temp_path / "empty.txt"
        empty_file.write_bytes(b"")

        result = hasher.compute_sha256(empty_file)
        expected = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        self.assertEqual(result.sha256_hash, expected)
        self.assertEqual(result.metadata.file_size_display, "0 B")

    def test_binary_file_parity_with_hashlib(self) -> None:
        raw_bytes = bytes(range(256)) * 8
        bin_file = self.temp_path / "sample.bin"
        bin_file.write_bytes(raw_bytes)

        result = hasher.compute_sha256(bin_file)
        expected = hashlib.sha256(raw_bytes).hexdigest().upper()
        self.assertEqual(result.sha256_hash, expected)
        self.assertEqual(result.metadata.file_size_bytes, len(raw_bytes))

    def test_special_characters_in_filename(self) -> None:
        tricky_name = "lab file [test] '1' $demo.txt"
        tricky_file = self.temp_path / tricky_name
        payload = b"ABES Cybersecurity Lab File Integrity Test"
        tricky_file.write_bytes(payload)

        result = hasher.compute_sha256(tricky_file)
        expected = hashlib.sha256(payload).hexdigest().upper()
        self.assertEqual(result.sha256_hash, expected)
        self.assertEqual(result.metadata.file_name, tricky_name)

    def test_avalanche_effect_single_character_change(self) -> None:
        file_a = self.temp_path / "version1.txt"
        file_b = self.temp_path / "version2.txt"
        file_a.write_text("Hello World", encoding="utf-8")
        file_b.write_text("Hello world", encoding="utf-8")

        hash_a = hasher.compute_sha256(file_a).sha256_hash
        hash_b = hasher.compute_sha256(file_b).sha256_hash
        self.assertNotEqual(hash_a, hash_b)

    def test_hashing_does_not_modify_file_or_timestamp(self) -> None:
        sample = self.temp_path / "readonly_check.txt"
        sample.write_text("Do not alter this content.", encoding="utf-8")
        before_stat = sample.stat()
        before_bytes = sample.read_bytes()

        hasher.compute_sha256(sample)

        after_stat = sample.stat()
        after_bytes = sample.read_bytes()
        self.assertEqual(before_bytes, after_bytes)
        self.assertEqual(before_stat.st_mtime_ns, after_stat.st_mtime_ns)

    def test_rejects_weak_algorithms_md5_and_sha1(self) -> None:
        sample = self.temp_path / "algo_test.txt"
        sample.write_text("test", encoding="utf-8")

        for weak_algo in ("MD5", "SHA1", "sha-1"):
            with self.subTest(algorithm=weak_algo):
                with self.assertRaises(hasher.InvalidAlgorithmError):
                    hasher.compute_sha256(sample, algorithm=weak_algo)

    def test_missing_file_raises_specific_error(self) -> None:
        missing = self.temp_path / "does_not_exist.txt"
        with self.assertRaises(hasher.MonitoredFileNotFoundError):
            hasher.compute_sha256(missing)

    def test_directory_path_raises_access_error(self) -> None:
        with self.assertRaises(hasher.MonitoredFileAccessError):
            hasher.compute_sha256(self.temp_path)

    def test_standalone_powershell_script_works(self) -> None:
        sample = self.temp_path / "ps_demo.txt"
        sample.write_bytes(b"abc")
        out_csv = self.temp_path / "out.csv"

        script_path = config.SCRIPTS_DIR / "verify_lab_files.ps1"
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script_path),
                "-Path",
                str(sample),
                "-OutCsv",
                str(out_csv),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        expected = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        self.assertIn(expected, completed.stdout.upper())
        self.assertTrue(out_csv.is_file())
        self.assertIn(expected, out_csv.read_text(encoding="utf-8").upper())


if __name__ == "__main__":
    unittest.main()
