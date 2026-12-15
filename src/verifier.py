"""File-integrity verification and SHA-256 baseline comparison engine.

Compares the current SHA-256 hash (computed via PowerShell Get-FileHash)
against the isolated baseline record and classifies the outcome as:
- INTEGRITY VERIFIED: Hashes match.
- FILE MODIFIED: Hashes do not match.
- FILE MISSING: Original file cannot be found.
- VERIFICATION ERROR: Unable to read file.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src import baseline_store, config, hasher


class VerificationError(Exception):
    """Base exception for verification workflow errors."""


class NoBaselineFoundError(VerificationError):
    """Raised when verifying a file that has no stored baseline record."""


@dataclass(frozen=True)
class VerificationResult:
    """Structured outcome of checking one monitored file against its baseline."""

    file_name: str
    file_path: str
    status: str
    is_verified: bool
    is_modified: bool
    is_missing: bool
    is_error: bool
    original_hash: str
    current_hash: str
    baseline_created_at: str
    verified_at: str
    baseline_size_bytes: int
    current_size_bytes: int | None
    baseline_modified_at: str
    current_modified_at: str
    change_expectation: str
    explanation: str
    conclusion: str
    algorithm: str = config.HASH_DISPLAY_NAME
    utility: str = config.PRIMARY_HASHING_UTILITY


def compare_hashes(original_hash: str, current_hash: str) -> bool:
    """Compare two SHA-256 hex strings safely in constant time."""
    return hmac.compare_digest(
        original_hash.strip().upper(),
        current_hash.strip().upper(),
    )


def _resolve_change_expectation(
    requested: str | None, default_value: str
) -> str:
    """Validate and normalize the Expected vs. Unexpected classification."""
    if requested is None or not requested.strip():
        return default_value
    cleaned = requested.strip()
    if cleaned not in config.CHANGE_EXPECTATION_OPTIONS:
        raise ValueError(
            f"Invalid change expectation '{requested}'. "
            f"Choose one of: {', '.join(config.CHANGE_EXPECTATION_OPTIONS)}"
        )
    if cleaned == config.CHANGE_EXPECTATION_NONE:
        return default_value
    return cleaned


class IntegrityVerifier:
    """Verifies monitored files against stored baselines without altering user files."""

    def __init__(self, store: baseline_store.BaselineStore) -> None:
        self.store = store

    def verify_file(
        self,
        file_path: str | Path,
        change_expectation: str | None = None,
        explanation: str = "",
    ) -> VerificationResult:
        """Re-hash file_path and compare against its saved baseline."""
        baseline = self.store.get_baseline(file_path)
        if baseline is None:
            raise NoBaselineFoundError(
                f"No baseline found for '{file_path}'. Generate a baseline hash first."
            )

        verified_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        user_note = explanation.strip()

        try:
            current = hasher.compute_sha256(baseline.file_path)
        except hasher.MonitoredFileNotFoundError:
            expectation = _resolve_change_expectation(
                change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED
            )
            reason = user_note or (
                "The monitored file could not be located at its baseline path "
                "(it may have been moved, renamed, or deleted)."
            )
            if expectation == config.CHANGE_EXPECTATION_EXPECTED:
                conclusion = (
                    "FILE MISSING (Expected): File absence was documented as expected "
                    "(e.g., authorized archival or removal). Verify change authorization."
                )
            else:
                conclusion = (
                    "FILE MISSING (Unexpected): Original file cannot be found. "
                    "Investigate unexpected deletion, move, or rename; hashes alone do not identify who moved it."
                )

            return VerificationResult(
                file_name=baseline.file_name,
                file_path=baseline.file_path,
                status=config.STATUS_MISSING,
                is_verified=False,
                is_modified=False,
                is_missing=True,
                is_error=False,
                original_hash=baseline.sha256_hash,
                current_hash="N/A (File Missing)",
                baseline_created_at=baseline.baseline_created_at,
                verified_at=verified_at,
                baseline_size_bytes=baseline.file_size_bytes,
                current_size_bytes=None,
                baseline_modified_at=baseline.last_modified,
                current_modified_at="N/A",
                change_expectation=expectation,
                explanation=reason,
                conclusion=conclusion,
            )
        except hasher.HashingError as exc:
            expectation = _resolve_change_expectation(
                change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED
            )
            reason = user_note or f"Unable to compute current SHA-256 hash: {exc}"
            return VerificationResult(
                file_name=baseline.file_name,
                file_path=baseline.file_path,
                status=config.STATUS_ERROR,
                is_verified=False,
                is_modified=False,
                is_missing=False,
                is_error=True,
                original_hash=baseline.sha256_hash,
                current_hash="N/A (Read Error)",
                baseline_created_at=baseline.baseline_created_at,
                verified_at=verified_at,
                baseline_size_bytes=baseline.file_size_bytes,
                current_size_bytes=None,
                baseline_modified_at=baseline.last_modified,
                current_modified_at="N/A",
                change_expectation=expectation,
                explanation=reason,
                conclusion=(
                    "VERIFICATION ERROR: Integrity could not be checked because the file "
                    "was unreadable or locked. Check permissions and retry."
                ),
            )

        if compare_hashes(baseline.sha256_hash, current.sha256_hash):
            reason = user_note or (
                "Current SHA-256 digest matches the stored baseline identically."
            )
            return VerificationResult(
                file_name=baseline.file_name,
                file_path=baseline.file_path,
                status=config.STATUS_VERIFIED,
                is_verified=True,
                is_modified=False,
                is_missing=False,
                is_error=False,
                original_hash=baseline.sha256_hash,
                current_hash=current.sha256_hash,
                baseline_created_at=baseline.baseline_created_at,
                verified_at=current.hashed_at,
                baseline_size_bytes=baseline.file_size_bytes,
                current_size_bytes=current.metadata.file_size_bytes,
                baseline_modified_at=baseline.last_modified,
                current_modified_at=current.metadata.modified_timestamp,
                change_expectation=config.CHANGE_EXPECTATION_NONE,
                explanation=reason,
                conclusion=(
                    "INTEGRITY VERIFIED: Current and baseline SHA-256 hashes match. "
                    "No unauthorized or unexpected changes were detected."
                ),
            )

        # Hashes differ -> file was modified
        expectation = _resolve_change_expectation(
            change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED
        )
        reason = user_note or (
            "Current SHA-256 hash differs from the stored baseline, confirming file contents changed."
        )
        if expectation == config.CHANGE_EXPECTATION_EXPECTED:
            conclusion = (
                "FILE MODIFIED (Expected Change): Contents changed and were documented as an "
                "authorized/expected update. Review and refresh the baseline only after approval."
            )
        else:
            conclusion = (
                "FILE MODIFIED (Unexpected Change): Hash mismatch detected! Treat as potential "
                "tampering or unintended edit. Note: hashes detect change, not who made the change."
            )

        return VerificationResult(
            file_name=baseline.file_name,
            file_path=baseline.file_path,
            status=config.STATUS_MODIFIED,
            is_verified=False,
            is_modified=True,
            is_missing=False,
            is_error=False,
            original_hash=baseline.sha256_hash,
            current_hash=current.sha256_hash,
            baseline_created_at=baseline.baseline_created_at,
            verified_at=current.hashed_at,
            baseline_size_bytes=baseline.file_size_bytes,
            current_size_bytes=current.metadata.file_size_bytes,
            baseline_modified_at=baseline.last_modified,
            current_modified_at=current.metadata.modified_timestamp,
            change_expectation=expectation,
            explanation=reason,
            conclusion=conclusion,
        )

    def verify_all(self) -> list[VerificationResult]:
        """Verify every file currently registered in the baseline store."""
        results: list[VerificationResult] = []
        for record in self.store.list_baselines():
            results.append(self.verify_file(record.file_path))
        return results
