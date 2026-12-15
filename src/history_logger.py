"""CSV activity log for baseline updates and integrity checks."""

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

_EVENT_LABELS = {
    config.STATUS_VERIFIED: "INTEGRITY VERIFIED",
    config.STATUS_MODIFIED: "FILE MODIFIED",
    config.STATUS_MISSING: "FILE MISSING",
    config.STATUS_ERROR: "VERIFICATION ERROR",
}


@dataclass(frozen=True)
class ActivityRecord:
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
    def from_row(cls, row: dict[str, str]) -> "ActivityRecord":
        return cls(**{col: row.get(col, "") for col in CSV_COLUMNS})


@dataclass(frozen=True)
class HistoryMetrics:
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
    return _EVENT_LABELS.get(status, status.upper())


class HistoryLogger:
    def __init__(self, history_path: str | Path = config.HISTORY_FILE):
        self.history_path = Path(history_path).resolve()

    def _ensure_header(self):
        self.history_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.history_path.exists() or self.history_path.stat().st_size == 0:
            with self.history_path.open("w", newline="", encoding="utf-8") as handle:
                csv.DictWriter(handle, fieldnames=CSV_COLUMNS).writeheader()

    def append_record(self, record: ActivityRecord) -> ActivityRecord:
        self._ensure_header()
        row = {col: getattr(record, col) for col in CSV_COLUMNS}
        with self.history_path.open("a", newline="", encoding="utf-8") as handle:
            csv.DictWriter(handle, fieldnames=CSV_COLUMNS).writerow(row)
        return record

    def log_baseline_event(
        self,
        record: baseline_store.BaselineRecord,
        event_type: str = "BASELINE SAVED",
        explanation: str = "",
    ) -> ActivityRecord:
        timestamp = (
            record.baseline_created_at
            if event_type == "BASELINE SAVED"
            else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        note = explanation.strip() or record.notes or f"{event_type.title()} in baselines.json"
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
        if not self.history_path.exists() or self.history_path.stat().st_size == 0:
            return []

        records = []
        with self.history_path.open("r", newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                if any(row.values()):
                    records.append(ActivityRecord.from_row(row))

        records.reverse()  # show newest entries first

        filter_val = event_filter.strip().upper()
        if filter_val and filter_val != "ALL":
            records = [r for r in records if r.event_type.upper() == filter_val]

        query = search_query.strip().lower()
        if query:
            records = [
                r for r in records
                if any(
                    query in field.lower()
                    for field in (r.file_name, r.file_path, r.explanation, r.status, r.change_expectation)
                )
            ]

        if limit is not None and limit >= 0:
            return records[:limit]
        return records

    def latest_verification_by_path(self) -> dict[str, str]:
        latest = {}
        for rec in self.list_history():
            key = baseline_store.normalize_path_key(rec.file_path)
            if key not in latest:
                latest[key] = rec.status
        return latest

    def get_metrics(self) -> HistoryMetrics:
        all_records = self.list_history()
        counts = {"INTEGRITY VERIFIED": 0, "FILE MODIFIED": 0, "FILE MISSING": 0, "VERIFICATION ERROR": 0}
        for rec in all_records:
            if rec.event_type in counts:
                counts[rec.event_type] += 1

        return HistoryMetrics(
            total_events=len(all_records),
            total_checks=sum(counts.values()),
            successful_checks=counts["INTEGRITY VERIFIED"],
            modified_checks=counts["FILE MODIFIED"],
            missing_checks=counts["FILE MISSING"],
            error_checks=counts["VERIFICATION ERROR"],
        )
