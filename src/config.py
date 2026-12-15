"""Central configuration and security constants for the File-Integrity Verifier.

Keeping paths, algorithm settings, and status labels in one module prevents
inconsistencies across the hashing engine, verifier, GUI, and report exporter.
"""

from pathlib import Path

# Project identity
PROJECT_TITLE = "File-Integrity Verification Using Cryptographic Hashing (SHA-256)"
PROJECT_SUBTITLE = "ABES Engineering College | B.Tech CSE — Cybersecurity Project (No. 14)"
PRIMARY_HASHING_UTILITY = "Windows PowerShell Get-FileHash"

# Approved cryptographic hash algorithm (MD5 and SHA-1 are intentionally excluded)
HASH_ALGORITHM = "SHA256"
HASH_DISPLAY_NAME = "SHA-256"
SHA256_HEX_LENGTH = 64

# Base paths (resolved relative to this file: <project_root>/src/config.py)
SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent

# Separate directories for security and organization:
# Baselines and logs live in DATA_DIR, completely isolated from monitored lab files.
DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_FILES_DIR = PROJECT_ROOT / "sample_lab_files"
REPORTS_DIR = PROJECT_ROOT / "reports"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
DOCS_DIR = PROJECT_ROOT / "docs"
TESTS_DIR = PROJECT_ROOT / "tests"
BACKUPS_DIR = PROJECT_ROOT / "backups"

# Data storage files (JSON/CSV instead of an external database)
BASELINES_FILE = DATA_DIR / "baselines.json"
HISTORY_FILE = DATA_DIR / "activity_history.csv"

# Standardized integrity verification statuses
STATUS_VERIFIED = "INTEGRITY VERIFIED: Hashes match."
STATUS_MODIFIED = "FILE MODIFIED: Hashes do not match."
STATUS_MISSING = "FILE MISSING: Original file cannot be found."
STATUS_ERROR = "VERIFICATION ERROR: Unable to read file."

# Classification options to fulfill the college task:
# "Document any changes and explain whether they were expected."
CHANGE_EXPECTATION_NONE = "Not Applicable (No Change)"
CHANGE_EXPECTATION_EXPECTED = "Expected Change"
CHANGE_EXPECTATION_UNEXPECTED = "Unexpected Change"
CHANGE_EXPECTATION_OPTIONS = (
    CHANGE_EXPECTATION_NONE,
    CHANGE_EXPECTATION_EXPECTED,
    CHANGE_EXPECTATION_UNEXPECTED,
)


def ensure_directories() -> None:
    """Create required runtime directories if they do not already exist."""
    for directory in (DATA_DIR, SAMPLE_FILES_DIR, REPORTS_DIR, BACKUPS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
