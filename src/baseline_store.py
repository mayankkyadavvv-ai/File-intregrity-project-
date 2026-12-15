"""Baseline creation and isolated JSON storage for SHA-256 file records.

Security principle:
Baseline records are stored separately from monitored files (in `data/baselines.json`)
so modifying or deleting a monitored file never alters its recorded baseline.
In production environments, the baseline file itself must be protected using
read-only permissions, OS access controls, or offline backups.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from src import config, hasher


class BaselineError(Exception):
    """Base exception for baseline storage operations."""


class BaselineExistsError(BaselineError):
    """Raised when saving a baseline for a file that already has one without overwrite=True."""


class BaselineCorruptedError(BaselineError):
    """Raised when the JSON baseline file cannot be parsed or has an invalid schema."""


@dataclass(frozen=True)
class BaselineRecord:
    """Represents one stored baseline SHA-256 snapshot for a monitored file."""

    file_name: str
    file_path: str
    file_size_bytes: int
    file_size_display: str
    last_modified: str
    sha256_hash: str
    algorithm: str
    utility: str
    baseline_created_at: str
    notes: str = ""

    @classmethod
    def from_dict(cls, raw: dict) -> BaselineRecord:
        """Build a BaselineRecord from a JSON dictionary with validation."""
        required_fields = (
            "file_name",
            "file_path",
            "file_size_bytes",
            "file_size_display",
            "last_modified",
            "sha256_hash",
            "algorithm",
            "utility",
            "baseline_created_at",
        )
        for field in required_fields:
            if field not in raw:
                raise BaselineCorruptedError(
                    f"Baseline record is missing required field '{field}'."
                )

        return cls(
            file_name=str(raw["file_name"]),
            file_path=str(raw["file_path"]),
            file_size_bytes=int(raw["file_size_bytes"]),
            file_size_display=str(raw["file_size_display"]),
            last_modified=str(raw["last_modified"]),
            sha256_hash=str(raw["sha256_hash"]).upper(),
            algorithm=str(raw["algorithm"]),
            utility=str(raw["utility"]),
            baseline_created_at=str(raw["baseline_created_at"]),
            notes=str(raw.get("notes", "")),
        )


def normalize_path_key(file_path: str | Path) -> str:
    """Create a canonical lookup key that works reliably on Windows paths."""
    return os.path.normcase(os.path.abspath(str(file_path)))


class BaselineStore:
    """Manages reading and writing SHA-256 baselines in an isolated JSON file."""

    def __init__(self, storage_path: str | Path = config.BASELINES_FILE) -> None:
        self.storage_path = Path(storage_path).resolve()

    def _empty_payload(self) -> dict:
        return {
            "schema_version": "1.0",
            "project": config.PROJECT_TITLE,
            "algorithm": config.HASH_DISPLAY_NAME,
            "security_note": (
                "Keep this baseline file separate from monitored files and restrict "
                "write access. Hashes detect changes but do not establish who modified a file."
            ),
            "records": {},
        }

    def _read_payload(self) -> dict:
        if not self.storage_path.exists():
            return self._empty_payload()

        try:
            text = self.storage_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise BaselineError(
                f"Unable to read baseline file '{self.storage_path}': {exc}"
            ) from exc

        if not text.strip():
            return self._empty_payload()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BaselineCorruptedError(
                f"Baseline store is not valid JSON ({self.storage_path}): {exc}"
            ) from exc

        if not isinstance(data, dict) or not isinstance(data.get("records"), dict):
            raise BaselineCorruptedError(
                f"Baseline store has an invalid structure: {self.storage_path}"
            )
        return data

    def _write_payload_atomic(self, payload: dict) -> None:
        """Write JSON safely using a temporary file and atomic replace."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, indent=2)

        temp_path: Path | None = None
        try:
            fd, raw_temp = tempfile.mkstemp(
                prefix=".baselines_",
                suffix=".tmp",
                dir=str(self.storage_path.parent),
                text=True,
            )
            temp_path = Path(raw_temp)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
            os.replace(temp_path, self.storage_path)
        except OSError as exc:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise BaselineError(
                f"Unable to save baseline file '{self.storage_path}': {exc}"
            ) from exc

    def save_baseline(
        self,
        hash_result: hasher.HashResult,
        notes: str = "",
        overwrite: bool = False,
    ) -> BaselineRecord:
        """Persist a HashResult as a baseline record.

        Raises BaselineExistsError if a baseline already exists for this file
        and overwrite=False, preventing accidental silent replacement.
        """
        target_key = normalize_path_key(hash_result.metadata.file_path)
        store_key = normalize_path_key(self.storage_path)
        if target_key == store_key:
            raise BaselineError(
                "Cannot monitor the baseline storage file itself; choose a lab file instead."
            )

        payload = self._read_payload()
        records = payload["records"]

        if target_key in records and not overwrite:
            raise BaselineExistsError(
                f"A baseline already exists for '{hash_result.metadata.file_name}'. "
                "Confirm overwrite before replacing it."
            )

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        record = BaselineRecord(
            file_name=hash_result.metadata.file_name,
            file_path=hash_result.metadata.file_path,
            file_size_bytes=hash_result.metadata.file_size_bytes,
            file_size_display=hash_result.metadata.file_size_display,
            last_modified=hash_result.metadata.modified_timestamp,
            sha256_hash=hash_result.sha256_hash,
            algorithm=hash_result.algorithm,
            utility=hash_result.utility,
            baseline_created_at=now_str,
            notes=notes.strip(),
        )
        records[target_key] = asdict(record)
        self._write_payload_atomic(payload)
        return record

    def create_baseline_for_file(
        self,
        file_path: str | Path,
        notes: str = "",
        overwrite: bool = False,
    ) -> BaselineRecord:
        """Compute a file's SHA-256 hash with Get-FileHash and store its baseline."""
        hash_result = hasher.compute_sha256(file_path)
        return self.save_baseline(hash_result, notes=notes, overwrite=overwrite)

    def get_baseline(self, file_path: str | Path) -> BaselineRecord | None:
        """Return the stored BaselineRecord for file_path, or None if not monitored."""
        payload = self._read_payload()
        key = normalize_path_key(file_path)
        raw = payload["records"].get(key)
        if raw is None:
            return None
        return BaselineRecord.from_dict(raw)

    def list_baselines(self) -> list[BaselineRecord]:
        """Return all stored baseline records ordered alphabetically by filename."""
        payload = self._read_payload()
        records = [
            BaselineRecord.from_dict(raw) for raw in payload["records"].values()
        ]
        records.sort(key=lambda r: (r.file_name.lower(), r.file_path.lower()))
        return records

    def remove_baseline(self, file_path: str | Path) -> bool:
        """Remove a monitored file's baseline entry (does NOT touch the file on disk)."""
        payload = self._read_payload()
        key = normalize_path_key(file_path)
        if key not in payload["records"]:
            return False
        del payload["records"][key]
        self._write_payload_atomic(payload)
        return True

    def count(self) -> int:
        """Return total number of monitored files with saved baselines."""
        payload = self._read_payload()
        return len(payload["records"])
