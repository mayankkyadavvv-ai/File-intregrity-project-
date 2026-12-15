"""SHA-256 hashing wrapper around Windows PowerShell Get-FileHash."""

import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src import config

_ENV_TARGET_KEY = "FIV_TARGET_FILE"
_SHA256_PATTERN = re.compile(r"^[0-9A-F]{64}$")


class HashingError(Exception):
    pass


class MonitoredFileNotFoundError(HashingError):
    pass


class MonitoredFileAccessError(HashingError):
    pass


class InvalidAlgorithmError(HashingError):
    pass


@dataclass(frozen=True)
class FileMetadata:
    file_name: str
    file_path: str
    file_size_bytes: int
    file_size_display: str
    modified_timestamp: str


@dataclass(frozen=True)
class HashResult:
    metadata: FileMetadata
    sha256_hash: str
    algorithm: str
    utility: str
    hashed_at: str


def format_file_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    size = float(size_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        size /= 1024.0
        if size < 1024.0 or unit == "TB":
            return f"{size:.2f} {unit}"
    return f"{size_bytes} B"


def _resolve_regular_file(file_path: str | Path) -> Path:
    raw = str(file_path).strip()
    if not raw:
        raise MonitoredFileNotFoundError("No file path provided.")

    target = Path(raw)
    if not target.exists():
        raise MonitoredFileNotFoundError(f"Original file cannot be found: {target}")
    if not target.is_file():
        raise MonitoredFileAccessError(f"Path is not a regular file: {target}")
    return target.resolve()


def get_file_metadata(file_path: str | Path) -> FileMetadata:
    resolved = _resolve_regular_file(file_path)
    try:
        st = resolved.stat()
    except OSError as exc:
        raise MonitoredFileAccessError(f"Could not stat {resolved}: {exc}") from exc

    mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    return FileMetadata(
        file_name=resolved.name,
        file_path=str(resolved),
        file_size_bytes=st.st_size,
        file_size_display=format_file_size(st.st_size),
        modified_timestamp=mtime,
    )


def compute_sha256(
    file_path: str | Path,
    algorithm: str = config.HASH_ALGORITHM,
    timeout_seconds: int = 60,
) -> HashResult:
    """Hash a file in read-only mode using PowerShell Get-FileHash."""
    if algorithm.strip().upper() != config.HASH_ALGORITHM:
        raise InvalidAlgorithmError(
            f"Unsupported algorithm '{algorithm}'. Only {config.HASH_DISPLAY_NAME} is allowed."
        )

    metadata = get_file_metadata(file_path)

    # Pass path via env + -LiteralPath so spaces, quotes, brackets, or '$' don't break PowerShell
    env = os.environ.copy()
    env[_ENV_TARGET_KEY] = metadata.file_path

    ps_script = (
        "$ErrorActionPreference = 'Stop'; "
        f"(Get-FileHash -LiteralPath $env:{_ENV_TARGET_KEY} -Algorithm SHA256).Hash"
    )
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            creationflags=creation_flags,
        )
    except FileNotFoundError as exc:
        raise HashingError("powershell.exe was not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise MonitoredFileAccessError(
            f"Timed out hashing {metadata.file_name} after {timeout_seconds}s."
        ) from exc
    except OSError as exc:
        raise MonitoredFileAccessError(f"Failed to run Get-FileHash: {exc}") from exc

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise MonitoredFileAccessError(
            f"Unable to hash '{metadata.file_name}': {err or 'Unknown PowerShell error'}"
        )

    digest = proc.stdout.strip().upper()
    if not _SHA256_PATTERN.fullmatch(digest):
        raise HashingError("Get-FileHash returned an invalid SHA-256 digest.")

    return HashResult(
        metadata=metadata,
        sha256_hash=digest,
        algorithm=config.HASH_DISPLAY_NAME,
        utility=config.PRIMARY_HASHING_UTILITY,
        hashed_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )
