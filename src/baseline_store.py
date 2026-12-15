"""JSON baseline storage kept separate from the monitored lab files."""

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from src import config, hasher


class BaselineError(Exception):
    pass


class BaselineExistsError(BaselineError):
    pass


class BaselineCorruptedError(BaselineError):
    pass


_REQUIRED_FIELDS = (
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


@dataclass(frozen=True)
class BaselineRecord:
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
    def from_dict(cls, raw: dict) -> "BaselineRecord":
        for field in _REQUIRED_FIELDS:
            if field not in raw:
                raise BaselineCorruptedError(f"Baseline record missing field '{field}'.")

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
    # Normalize casing so lookups match regardless of Windows path case
    return os.path.normcase(os.path.abspath(str(file_path)))


class BaselineStore:
    def __init__(self, storage_path: str | Path = config.BASELINES_FILE):
        self.storage_path = Path(storage_path).resolve()

    def _empty_payload(self) -> dict:
        return {
            "schema_version": "1.0",
            "project": config.PROJECT_TITLE,
            "algorithm": config.HASH_DISPLAY_NAME,
            "security_note": (
                "Keep this baseline file separate from monitored files and protect write access. "
                "Hashes show whether a file changed, not who changed it."
            ),
            "records": {},
        }

    def _read_payload(self) -> dict:
        if not self.storage_path.exists():
            return self._empty_payload()

        try:
            text = self.storage_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise BaselineError(f"Could not read '{self.storage_path}': {exc}") from exc

        if not text.strip():
            return self._empty_payload()

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BaselineCorruptedError(
                f"Invalid JSON in baseline file ({self.storage_path}): {exc}"
            ) from exc

        if not isinstance(data, dict) or not isinstance(data.get("records"), dict):
            raise BaselineCorruptedError(f"Malformed baseline file: {self.storage_path}")
        return data

    def _write_payload_atomic(self, payload: dict):
        # Write via temp file + os.replace so a crash mid-save won't corrupt baselines.json
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(payload, indent=2)

        temp_path = None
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
            raise BaselineError(f"Could not write '{self.storage_path}': {exc}") from exc

    def save_baseline(
        self,
        hash_result: hasher.HashResult,
        notes: str = "",
        overwrite: bool = False,
    ) -> BaselineRecord:
        target_key = normalize_path_key(hash_result.metadata.file_path)
        if target_key == normalize_path_key(self.storage_path):
            raise BaselineError("Cannot monitor the baseline file itself; pick a lab file instead.")

        payload = self._read_payload()
        records = payload["records"]

        if target_key in records and not overwrite:
            raise BaselineExistsError(
                f"Baseline already exists for '{hash_result.metadata.file_name}'. "
                "Confirm overwrite before replacing it."
            )

        record = BaselineRecord(
            file_name=hash_result.metadata.file_name,
            file_path=hash_result.metadata.file_path,
            file_size_bytes=hash_result.metadata.file_size_bytes,
            file_size_display=hash_result.metadata.file_size_display,
            last_modified=hash_result.metadata.modified_timestamp,
            sha256_hash=hash_result.sha256_hash,
            algorithm=hash_result.algorithm,
            utility=hash_result.utility,
            baseline_created_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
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
        hash_result = hasher.compute_sha256(file_path)
        return self.save_baseline(hash_result, notes=notes, overwrite=overwrite)

    def get_baseline(self, file_path: str | Path) -> BaselineRecord | None:
        payload = self._read_payload()
        raw = payload["records"].get(normalize_path_key(file_path))
        return None if raw is None else BaselineRecord.from_dict(raw)

    def list_baselines(self) -> list[BaselineRecord]:
        payload = self._read_payload()
        records = [BaselineRecord.from_dict(raw) for raw in payload["records"].values()]
        records.sort(key=lambda r: (r.file_name.lower(), r.file_path.lower()))
        return records

    def remove_baseline(self, file_path: str | Path) -> bool:
        payload = self._read_payload()
        key = normalize_path_key(file_path)
        if key not in payload["records"]:
            return False
        del payload["records"][key]
        self._write_payload_atomic(payload)
        return True

    def count(self) -> int:
        return len(self._read_payload()["records"])
