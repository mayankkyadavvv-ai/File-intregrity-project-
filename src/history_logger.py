"""Persistent CSV activity history logger for file-integrity operations.

Stores baseline creations, baseline removals, and SHA-256 verification checks
in `data/activity_history.csv` (separated from monitored lab files).
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src import baseline_store, config, verifier

CSV_COLUMNS = (
    "timestamp",
    "event_type",
    "file_name",
    "file_path",
    "status",
    "original_hash",
    "current_hash",
    "change_expectation",
    "explanation",
)


@dataclass(frozen=True)
class ActivityRecord:
    """Single logged integrity activity or verification check."""

    timestamp: str
    event_type: str
    file_name: str
    file_path: str
    status: str
    original_hash: str
    current_hash: str
    change_expectation: str
    explanation: str

    @classmethod
    def from_row(cls, row: dict[str, str]) -> ActivityRecord:
        return cls(
            timestamp=row.get("timestamp", ""),
            event_type=row.get("event_type", ""),
            file_name=row.get("file_name", ""),
            file_path=row.get("file_path", ""),
            status=row.get("status", ""),
            original_hash=row.get("original_hash", ""),
            current_hash=row.get("current_hash", ""),
            change_expectation=row.get("change_expectation", ""),
            explanation=row.get("explanation", ""),
        )


@dataclass(frozen=True)
class HistoryMetrics:
    """Aggregate verification counters computed from persistent history."""

    total_events: int
    total_checks: int
    successful_checks: int
    modified_checks: int
    missing_checks: int
    error_checks: int

    @property
    def verification_failures(self) -> int:
        return self.modified_checks + self.missing_checks + self.error_checks


def classify_event_type(status: str) -> str:
    """Map standardized status text to a short event label."""
    if status == config.STATUS_VERIFIED:
        return "INTEGRITY VERIFIED"
    if status == config.STATUS_MODIFIED:
        return "FILE MODIFIED"
    if status == config.STATUS_MISSING:
        return "FILE MISSING"
    if status == config.STATUS_ERROR:
        return "VERIFICATION ERROR"
    return status.upper()


class HistoryLogger:
    """Appends and queries integrity verification activity in CSV format."""

    def __init__(self, history_path: str | Path = config.HISTORY_FILE) -> None:
        self.history_path = Path(history_path).resolve()

    def _ensure_header(self) -> None:
        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.history_path.exists() or self.history_path.stat().st_size == 0:
            with self.history_path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
                writer.writeheader()

    def append_record(self, record: ActivityRecord) -> ActivityRecord:
        """Append one ActivityRecord cleanly to the CSV log."""
        self._ensure_header()
        row = {
            "timestamp": record.timestamp,
            "event_type": record.event_type,
            "file_name": record.file_name,
            "file_path": record.file_path,
            "status": record.status,
            "original_hash": record.original_hash,
            "current_hash": record.current_hash,
            "change_expectation": record.change_expectation,
            "explanation": record.explanation,
        }
        with self.history_path.open("a", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
            writer.writerow(row)
        return record

    def log_baseline_event(
        self,
        record: baseline_store.BaselineRecord,
        event_type: str = "BASELINE SAVED",
        explanation: str = "",
    ) -> ActivityRecord:
        """Record a baseline creation or removal event."""
        timestamp = (
            record.baseline_created_at
            if event_type == "BASELINE SAVED"
            else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        note = explanation.strip() or record.notes or f"{event_type.title()} in isolated JSON store"
        entry = ActivityRecord(
            timestamp=timestamp,
            event_type=event_type,
            file_name=record.file_name,
            file_path=record.file_path,
            status=event_type,
            original_hash=record.sha256_hash,
            current_hash=record.sha256_hash if event_type == "BASELINE SAVED" else "N/A",
            change_expectation=config.CHANGE_EXPECTATION_NONE,
            explanation=note,
        )
        return self.append_record(entry)

    def log_verification(self, result: verifier.VerificationResult) -> ActivityRecord:
        """Record the full outcome of an IntegrityVerifier check."""
        entry = ActivityRecord(
            timestamp=result.verified_at,
            event_type=classify_event_type(result.status),
            file_name=result.file_name,
            file_path=result.file_path,
            status=result.status,
            original_hash=result.original_hash,
            current_hash=result.current_hash,
            change_expectation=result.change_expectation,
            explanation=result.explanation,
        )
        return self.append_record(entry)

    def list_history(
        self,
        limit: int | None = None,
        search_query: str = "",
        event_filter: str = "ALL",
    ) -> list[ActivityRecord]:
        """Load logged records (newest first) with optional text and event filtering."""
        if not self.history_path.exists() or self.history_path.stat().st_size == 0:
            return []

        records: list[ActivityRecord] = []
        with self.history_path.open("r", newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                if not any(row.values()):
                    continue
                records.append(ActivityRecord.from_row(row))

        # Most recent events first
        records.reverse()

        normalized_filter = event_filter.strip().upper()
        if normalized_filter and normalized_filter != "ALL":
            records = [
                r for r in records if r.event_type.upper() == normalized_filter
            ]

        query = search_query.strip().lower()
        if query:
            records = [
                r
                for r in records
                if query in r.file_name.lower()
                or query in r.file_path.lower()
                or query in r.explanation.lower()
                or query in r.status.lower()
                or query in r.change_expectation.lower()
            ]

        if limit is not None and limit >= 0:
            return records[:limit]
        return records

    def latest_verification_by_path(self) -> dict[str, str]:
        """Return latest logged status per normalized file path."""
        latest: dict[str, str] = {}
        # list_history returns newest first, so keep the first seen status per path
        for rec in self.list_history():
            key = baseline_store.normalize_path_key(rec.file_path)
            if key not in latest:
                latest[key] = rec.status
        return latest

    def get_metrics(self) -> HistoryMetrics:
        """Compute persistent KPI totals from all logged verification activities."""
        all_records = self.list_history()
        successful = sum(1 for r in all_records if r.event_type == "INTEGRITY VERIFIED")
        modified = sum(1 for r in all_records if r.event_type == "FILE MODIFIED")
        missing = sum(1 for r in all_records if r.event_type == "FILE MISSING")
        errors = sum(1 for r in all_records if r.event_type == "VERIFICATION ERROR")
        total_checks = successful + modified + missing + errors

        return HistoryMetrics(
            total_events=len(all_records),
            total_checks=total_checks,
            successful_checks=successful,
            modified_checks=modified,
            missing_checks=missing,
            error_checks=errors,
        )
