"""Shared paths, hashing constants, and status strings used across the app."""

from pathlib import Path

PROJECT_TITLE = "File-Integrity Verification Using Cryptographic Hashing (SHA-256)"
PROJECT_SUBTITLE = "ABES Engineering College | B.Tech CSE - Cybersecurity Project (No. 14)"
PRIMARY_HASHING_UTILITY = "Windows PowerShell Get-FileHash"

# Stick to SHA-256 only (MD5 and SHA-1 have collision weaknesses)
HASH_ALGORITHM = "SHA256"
HASH_DISPLAY_NAME = "SHA-256"
SHA256_HEX_LENGTH = 64

SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent

# Keep baselines and history logs separate from the monitored lab files
DATA_DIR = PROJECT_ROOT / "data"
SAMPLE_FILES_DIR = PROJECT_ROOT / "sample_lab_files"
REPORTS_DIR = PROJECT_ROOT / "reports"
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
DOCS_DIR = PROJECT_ROOT / "docs"
TESTS_DIR = PROJECT_ROOT / "tests"
BACKUPS_DIR = PROJECT_ROOT / "backups"

BASELINES_FILE = DATA_DIR / "baselines.json"
HISTORY_FILE = DATA_DIR / "activity_history.csv"

STATUS_VERIFIED = "INTEGRITY VERIFIED: Hashes match."
STATUS_MODIFIED = "FILE MODIFIED: Hashes do not match."
STATUS_MISSING = "FILE MISSING: Original file cannot be found."
STATUS_ERROR = "VERIFICATION ERROR: Unable to read file."

CHANGE_EXPECTATION_NONE = "Not Applicable (No Change)"
CHANGE_EXPECTATION_EXPECTED = "Expected Change"
CHANGE_EXPECTATION_UNEXPECTED = "Unexpected Change"
CHANGE_EXPECTATION_OPTIONS = (
    CHANGE_EXPECTATION_NONE,
    CHANGE_EXPECTATION_EXPECTED,
    CHANGE_EXPECTATION_UNEXPECTED,
)


def ensure_directories():
    for folder in (DATA_DIR, SAMPLE_FILES_DIR, REPORTS_DIR, BACKUPS_DIR):
        folder.mkdir(parents=True, exist_ok=True)
