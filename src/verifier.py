"""SHA-256 verification and baseline comparison logic."""

import hmac
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src import baseline_store, config, hasher


class VerificationError(Exception):
    pass


class NoBaselineFoundError(VerificationError):
    pass


@dataclass(frozen=True)
class VerificationResult:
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
    return hmac.compare_digest(original_hash.strip().upper(), current_hash.strip().upper())


def _resolve_expectation(requested: str | None, fallback: str) -> str:
    if requested is None or not requested.strip():
        return fallback
    cleaned = requested.strip()
    if cleaned not in config.CHANGE_EXPECTATION_OPTIONS:
        raise ValueError(
            f"Invalid change expectation '{requested}'. "
            f"Valid options: {', '.join(config.CHANGE_EXPECTATION_OPTIONS)}"
        )
    return fallback if cleaned == config.CHANGE_EXPECTATION_NONE else cleaned


def _build_result(
    baseline: baseline_store.BaselineRecord,
    status: str,
    current_hash: str,
    verified_at: str,
    current_size_bytes: int | None,
    current_modified_at: str,
    change_expectation: str,
    explanation: str,
    conclusion: str,
) -> VerificationResult:
    return VerificationResult(
        file_name=baseline.file_name,
        file_path=baseline.file_path,
        status=status,
        is_verified=(status == config.STATUS_VERIFIED),
        is_modified=(status == config.STATUS_MODIFIED),
        is_missing=(status == config.STATUS_MISSING),
        is_error=(status == config.STATUS_ERROR),
        original_hash=baseline.sha256_hash,
        current_hash=current_hash,
        baseline_created_at=baseline.baseline_created_at,
        verified_at=verified_at,
        baseline_size_bytes=baseline.file_size_bytes,
        current_size_bytes=current_size_bytes,
        baseline_modified_at=baseline.last_modified,
        current_modified_at=current_modified_at,
        change_expectation=change_expectation,
        explanation=explanation,
        conclusion=conclusion,
    )


class IntegrityVerifier:
    def __init__(self, store: baseline_store.BaselineStore):
        self.store = store

    def verify_file(
        self,
        file_path: str | Path,
        change_expectation: str | None = None,
        explanation: str = "",
    ) -> VerificationResult:
        baseline = self.store.get_baseline(file_path)
        if baseline is None:
            raise NoBaselineFoundError(
                f"No baseline found for '{file_path}'. Save a baseline hash first."
            )

        checked_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        note = explanation.strip()

        try:
            current = hasher.compute_sha256(baseline.file_path)
        except hasher.MonitoredFileNotFoundError:
            exp = _resolve_expectation(change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED)
            reason = note or "File was not found at its baseline path (moved, renamed, or deleted)."
            if exp == config.CHANGE_EXPECTATION_EXPECTED:
                conclusion = (
                    "FILE MISSING (Expected): Absence was marked as expected "
                    "(e.g., planned archival or removal)."
                )
            else:
                conclusion = (
                    "FILE MISSING (Unexpected): Original file could not be found. "
                    "Check for unexpected move, rename, or deletion."
                )
            return _build_result(
                baseline=baseline,
                status=config.STATUS_MISSING,
                current_hash="N/A (File Missing)",
                verified_at=checked_at,
                current_size_bytes=None,
                current_modified_at="N/A",
                change_expectation=exp,
                explanation=reason,
                conclusion=conclusion,
            )
        except hasher.HashingError as exc:
            exp = _resolve_expectation(change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED)
            return _build_result(
                baseline=baseline,
                status=config.STATUS_ERROR,
                current_hash="N/A (Read Error)",
                verified_at=checked_at,
                current_size_bytes=None,
                current_modified_at="N/A",
                change_expectation=exp,
                explanation=note or f"Could not compute current SHA-256 hash: {exc}",
                conclusion=(
                    "VERIFICATION ERROR: File was locked or unreadable during hashing. "
                    "Check file permissions and try again."
                ),
            )

        if compare_hashes(baseline.sha256_hash, current.sha256_hash):
            return _build_result(
                baseline=baseline,
                status=config.STATUS_VERIFIED,
                current_hash=current.sha256_hash,
                verified_at=current.hashed_at,
                current_size_bytes=current.metadata.file_size_bytes,
                current_modified_at=current.metadata.modified_timestamp,
                change_expectation=config.CHANGE_EXPECTATION_NONE,
                explanation=note or "Current SHA-256 hash matches the saved baseline.",
                conclusion=(
                    "INTEGRITY VERIFIED: Current and baseline SHA-256 hashes match. "
                    "No content changes detected."
                ),
            )

        exp = _resolve_expectation(change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED)
        reason = note or "SHA-256 mismatch detected; file contents differ from the saved baseline."
        if exp == config.CHANGE_EXPECTATION_EXPECTED:
            conclusion = (
                "FILE MODIFIED (Expected Change): Contents changed and were marked as an "
                "expected update. Refresh the baseline once verified."
            )
        else:
            conclusion = (
                "FILE MODIFIED (Unexpected Change): Hash mismatch detected! Treat as tampering "
                "or unintended edit. Note: hashes show what changed, not who made the change."
            )
        return _build_result(
            baseline=baseline,
            status=config.STATUS_MODIFIED,
            current_hash=current.sha256_hash,
            verified_at=current.hashed_at,
            current_size_bytes=current.metadata.file_size_bytes,
            current_modified_at=current.metadata.modified_timestamp,
            change_expectation=exp,
            explanation=reason,
            conclusion=conclusion,
        )

    def verify_all(self) -> list[VerificationResult]:
        return [self.verify_file(rec.file_path) for rec in self.store.list_baselines()]
