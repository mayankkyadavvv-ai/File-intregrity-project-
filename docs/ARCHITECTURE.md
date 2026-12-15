# Project Architecture — File-Integrity Verification Using SHA-256

## 1. Folder Structure

```text
file-integrity-verifier/
├── src/                    # Core Python application modules (stdlib only)
│   ├── __init__.py         # Package metadata
│   └── config.py           # Central paths, SHA-256 settings, and status constants
├── scripts/                # Standalone PowerShell Get-FileHash demonstration scripts (Stage 3+)
├── data/                   # Isolated baseline records (JSON) & activity log (CSV)
├── sample_lab_files/       # Local authorized sample files for testing & demonstrations
├── reports/                # Exported integrity verification reports
├── tests/                  # Automated unittest suite verifying each stage
├── docs/                   # Architecture, stage progress tracker, report, PPTX, Viva Q&A
└── backups/                # Pre-modification snapshots before major stage edits
```

## 2. Logical Data Flow

```text
[Selected Lab File] (read-only)
        │
        ▼
[Windows PowerShell Get-FileHash -Algorithm SHA256]  (Stage 3: src/hasher.py)
        │
        ├──► Save Baseline ──► [data/baselines.json]    (Stage 4: src/baseline_store.py)
        │
        └──► Verify Integrity (compare current vs. baseline) (Stage 5: src/verifier.py)
                   │
                   ├──► INTEGRITY VERIFIED: Hashes match.
                   ├──► FILE MODIFIED: Hashes do not match. (+ Expected / Unexpected note)
                   ├──► FILE MISSING: Original file cannot be found.
                   └──► VERIFICATION ERROR: Unable to read file.
                             │
                             ├──► [data/activity_history.csv] (Stage 7)
                             └──► [reports/*.txt | *.html]     (Stage 7)
```

## 3. Built-in Security Design Principles

1. **Trusted Algorithm Only**: Uses `SHA256` exclusively; weak/broken algorithms (`MD5`, `SHA1`) are excluded.
2. **Read-Only File Handling**: Hashing reads bytes without altering timestamps, permissions, or file contents.
3. **Baseline Isolation**: Baseline records (`data/baselines.json`) are stored separately from monitored lab files (`sample_lab_files/`) and must be protected against unauthorized edits.
4. **Expected vs. Unexpected Documentation**: Records whether a detected modification was authorized/expected or unexpected, directly fulfilling Official Project No. 14's requirement.
5. **Attribution Awareness**: Cryptographic hashes detect *whether* a file changed, not *who* changed it (OS audit logs/access controls are required for attribution).
