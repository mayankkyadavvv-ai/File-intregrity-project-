"""SHA-256 hashing engine powered by Windows PowerShell Get-FileHash.

This module computes cryptographic hashes in strictly read-only mode without
modifying monitored files or exposing sensitive file contents in logs.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src import config

_HEX_DIGITS = frozenset("0123456789ABCDEF")
_ENV_TARGET_KEY = "FIV_TARGET_FILE"


class HashingError(Exception):
    """Base exception raised when SHA-256 hashing cannot be completed."""


class MonitoredFileNotFoundError(HashingError):
    """Raised when the target file does not exist on disk."""


class MonitoredFileAccessError(HashingError):
    """Raised when the target path is a directory, locked, or unreadable."""


class InvalidAlgorithmError(HashingError):
    """Raised if a disallowed or non-SHA256 hash algorithm is requested."""


@dataclass(frozen=True)
class FileMetadata:
    """Basic filesystem metadata shown during file selection and reporting."""

    file_name: str
    file_path: str
    file_size_bytes: int
    file_size_display: str
    modified_timestamp: str


@dataclass(frozen=True)
class HashResult:
    """Complete result returned after computing a file's SHA-256 hash."""

    metadata: FileMetadata
    sha256_hash: str
    algorithm: str
    utility: str
    hashed_at: str


def format_file_size(size_bytes: int) -> str:
    """Convert raw byte size into a beginner-friendly human-readable string."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    units = ("KB", "MB", "GB", "TB")
    size = float(size_bytes)
    for unit in units:
        size /= 1024.0
        if size < 1024.0 or unit == units[-1]:
            return f"{size:.2f} {unit}"
    return f"{size_bytes} B"


def _validate_target_file(file_path: str | Path) -> Path:
    """Verify the target path exists and refers to a regular file."""
    raw_text = str(file_path).strip()
    if not raw_text:
        raise MonitoredFileNotFoundError("No file path was provided.")

    target = Path(raw_text)
    if not target.exists():
        raise MonitoredFileNotFoundError(f"Original file cannot be found: {target}")
    if not target.is_file():
        raise MonitoredFileAccessError(
            f"Target path is not a regular file: {target}"
        )
    return target.resolve()


def get_file_metadata(file_path: str | Path) -> FileMetadata:
    """Read filename, resolved path, byte size, and modified timestamp safely."""
    resolved = _validate_target_file(file_path)
    try:
        stat_info = resolved.stat()
    except OSError as exc:
        raise MonitoredFileAccessError(
            f"Unable to read file metadata for {resolved}: {exc}"
        ) from exc

    modified_dt = datetime.fromtimestamp(stat_info.st_mtime)
    return FileMetadata(
        file_name=resolved.name,
        file_path=str(resolved),
        file_size_bytes=stat_info.st_size,
        file_size_display=format_file_size(stat_info.st_size),
        modified_timestamp=modified_dt.strftime("%Y-%m-%d %H:%M:%S"),
    )


def _validate_sha256_hex(raw_hash: str) -> str:
    """Confirm the returned digest is an exact 64-character uppercase hex string."""
    cleaned = raw_hash.strip().upper()
    if len(cleaned) != config.SHA256_HEX_LENGTH or any(
        ch not in _HEX_DIGITS for ch in cleaned
    ):
        raise HashingError(
            "Hashing utility returned an invalid SHA-256 digest format."
        )
    return cleaned


def compute_sha256(
    file_path: str | Path,
    algorithm: str = config.HASH_ALGORITHM,
    timeout_seconds: int = 60,
) -> HashResult:
    """Compute a file's SHA-256 hash using Windows PowerShell Get-FileHash.

    Passes the target file path via an environment variable and `-LiteralPath`
    so filenames with spaces, quotes, brackets, or `$` are handled safely.
    """
    normalized_algo = algorithm.strip().upper()
    if normalized_algo != config.HASH_ALGORITHM:
        raise InvalidAlgorithmError(
            f"Unsupported algorithm '{algorithm}'. Only {config.HASH_DISPLAY_NAME} is permitted."
        )

    metadata = get_file_metadata(file_path)

    # Pass path through environment variable to avoid PowerShell string quoting issues.
    env = os.environ.copy()
    env[_ENV_TARGET_KEY] = metadata.file_path

    ps_command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$res = Get-FileHash -LiteralPath $env:{_ENV_TARGET_KEY} -Algorithm SHA256; "
        "Write-Output $res.Hash"
    )
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_command,
            ],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            creationflags=creation_flags,
        )
    except FileNotFoundError as exc:
        raise HashingError(
            "Windows PowerShell (powershell.exe) was not found on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise MonitoredFileAccessError(
            f"Timed out while hashing {metadata.file_name} after {timeout_seconds}s."
        ) from exc
    except OSError as exc:
        raise MonitoredFileAccessError(
            f"Failed to launch Get-FileHash for {metadata.file_name}: {exc}"
        ) from exc

    if completed.returncode != 0:
        err_msg = (completed.stderr or completed.stdout or "").strip()
        raise MonitoredFileAccessError(
            f"Unable to hash '{metadata.file_name}': {err_msg or 'Unknown PowerShell error'}"
        )

    digest = _validate_sha256_hex(completed.stdout)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return HashResult(
        metadata=metadata,
        sha256_hash=digest,
        algorithm=config.HASH_DISPLAY_NAME,
        utility=config.PRIMARY_HASHING_UTILITY,
        hashed_at=now_str,
    )
