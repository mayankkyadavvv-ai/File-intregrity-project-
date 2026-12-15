# Project Architecture - File-Integrity Verification Using SHA-256

## 1. Folder Structure

```text
file-integrity-verifier/
|-- src/                    # Core Python modules (standard library only)
|   |-- __init__.py         # Package metadata
|   |-- config.py           # Central paths, SHA-256 settings, and status constants
|   |-- hasher.py           # Read-only PowerShell Get-FileHash wrapper
|   |-- baseline_store.py   # Isolated JSON baseline manager
|   |-- verifier.py         # Constant-time hash verification & change notes
|   |-- history_logger.py   # Persistent CSV activity log & KPI counters
|   |-- report_generator.py # TXT and printable HTML report builder
|   `-- gui.py              # 4-tab Tkinter desktop dashboard
|-- scripts/                # Standalone PowerShell Get-FileHash CLI script
|-- data/                   # Isolated baseline records (JSON) & activity log (CSV)
|-- sample_lab_files/       # Local authorized sample files for demonstrations
|-- reports/                # Exported integrity verification reports
|-- tests/                  # 42 automated unittest cases
`-- docs/                   # Architecture, test matrix, report, slides, Viva Q&A
```

## 2. Logical Data Flow

```text
[Selected Lab File] (read-only)
        |
        v
[Windows PowerShell Get-FileHash -Algorithm SHA256]  (src/hasher.py)
        |
        +--> Save Baseline --> [data/baselines.json]    (src/baseline_store.py)
        |
        `--> Verify Integrity (current vs. baseline)    (src/verifier.py)
                   |
                   +--> INTEGRITY VERIFIED: Hashes match.
                   +--> FILE MODIFIED: Hashes do not match. (+ Expected / Unexpected note)
                   +--> FILE MISSING: Original file cannot be found.
                   `--> VERIFICATION ERROR: Unable to read file.
                             |
                             +--> [data/activity_history.csv] (src/history_logger.py)
                             `--> [reports/*.txt | *.html]     (src/report_generator.py)
```

## 3. Built-in Security Principles

1. **SHA-256 Only**: Weak/broken algorithms (`MD5`, `SHA1`) are explicitly rejected.
2. **Read-Only File Handling**: Hashing reads bytes without altering timestamps, permissions, or file contents.
3. **Baseline Isolation**: Baseline records (`data/baselines.json`) stay separated from monitored lab files (`sample_lab_files/`) and should be protected against unauthorized writes.
4. **Expected vs. Unexpected Documentation**: Records whether a modification was expected or unexpected with operator notes.
5. **Attribution Awareness**: Cryptographic hashes prove *whether* a file changed, not *who* modified it (OS audit logs and NTFS ACLs are needed for attribution).
