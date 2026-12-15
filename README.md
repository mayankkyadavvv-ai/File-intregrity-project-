# File-Integrity Verification Using Cryptographic Hashing (SHA-256)

**Institution:** ABES Engineering College, Ghaziabad - B.Tech CSE (Cybersecurity Domain)  
**Project Reference:** Project No. 14 - *File-Integrity Verification*  
**Objective:** *"Use an existing file-integrity or hashing utility to record and compare hashes of selected lab files. Document any changes and explain whether they were expected."*

---

## Key Features

- **SHA-256 Hashing Engine**: Wraps **Windows PowerShell `Get-FileHash -Algorithm SHA256`** in read-only mode (MD5 and SHA-1 are blocked).
- **Isolated Baseline Store (`data/baselines.json`)**: Keeps baseline hashes separate from monitored files, writes atomically via a temporary file, and asks confirmation before overwriting an existing baseline.
- **Integrity Comparison & Statuses**: Classifies each check as:
  - `INTEGRITY VERIFIED: Hashes match.`
  - `FILE MODIFIED: Hashes do not match.`
  - `FILE MISSING: Original file cannot be found.`
  - `VERIFICATION ERROR: Unable to read file.`
- **Expected vs. Unexpected Change Notes**: Lets you mark modifications as expected or unexpected along with a written explanation.
- **CSV Activity History (`data/activity_history.csv`)**: Searchable and filterable history table with live KPI counters saved across restarts.
- **Report Export (`reports/`)**: Generates non-overwriting single-file and batch verification reports in `.txt` and printable `.html` formats.
- **Standard Library Only**: Runs natively on Windows 10/11 with Python 3.10+ (`tkinter`/`ttk`) and Windows PowerShell 5.1.

---

## Project Structure

```text
file-integrity-verifier/
|-- README.md
|-- run_app.bat                          # Windows GUI launcher
|-- requirements-docs.txt                # Optional python-pptx dependency for slides
|-- src/
|   |-- __init__.py
|   |-- config.py                        # Paths, SHA-256 constants, status labels
|   |-- hasher.py                        # PowerShell Get-FileHash wrapper
|   |-- baseline_store.py                # Isolated JSON baseline manager
|   |-- verifier.py                      # Constant-time hash comparison & verdicts
|   |-- history_logger.py                # Persistent CSV log & KPI metrics
|   |-- report_generator.py              # TXT & HTML report exporter
|   `-- gui.py                           # 4-tab Tkinter desktop application
|-- scripts/
|   `-- verify_lab_files.ps1             # Standalone PowerShell Get-FileHash CLI script
|-- sample_lab_files/                    # Sample config & policy files for testing
|-- data/                                # Runtime baselines.json & activity_history.csv (gitignored)
|-- reports/                             # Exported reports (gitignored)
|-- tests/                               # 42 automated unittest cases
|-- docs/
|   |-- ARCHITECTURE.md
|   |-- PROJECT_PROGRESS.md
|   |-- TEST_CASES_AND_RESULTS.md
|   |-- PROJECT_REPORT.md / .html / .pdf
|   |-- FILE_INTEGRITY_LAB_SUMMARY_MONOCHROME.pdf
|   |-- File_Integrity_Verification_Presentation.pptx
|   |-- VIVA_QA_AND_SPEECH.md
|   `-- screenshots/
`-- backups/                             # Local backup directory (gitignored)
```

---

## How to Run

### Option 1: Desktop GUI
Double-click `run_app.bat` inside the repository folder, or run from PowerShell:

```powershell
cd path\to\file-integrity-verifier
python -m src.gui
```

### Option 2: Standalone PowerShell Script
Compute SHA-256 digests directly in PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files
```

Optional CSV export:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files -OutCsv .\reports\ps_hashes.csv
```

---

## Lab Demonstration Scenarios

1. **Normal File Check:** Select `sample_lab_files/lab_security_policy.txt`, save its baseline, and click **Verify File Integrity** -> `INTEGRITY VERIFIED: Hashes match.`
2. **Modified File (Expected & Unexpected):** Edit `sample_lab_files/app_settings.ini` (select **Expected Change**) or `sample_lab_files/firewall_rules.conf` (select **Unexpected Change**), enter an explanation, and verify -> `FILE MODIFIED: Hashes do not match.`
3. **Missing File Check:** Move or rename a monitored file after saving its baseline, then verify -> `FILE MISSING: Original file cannot be found.`
4. **Export Reports:** Select `HTML` or `TXT` and click **Generate Report** (or **Export Batch Report** on the Dashboard).

---

## Running Tests

Run all 42 unit and GUI tests:

```powershell
python -m unittest discover -s tests -v
```

---

## Security Notes

- **SHA-256 Only:** Weak algorithms (`MD5`, `SHA-1`) are blocked.
- **Detection vs. Attribution:** File hashes confirm *whether* file bytes changed, not *who* modified them (OS audit logs and NTFS ACLs are required for attribution).
- **Baseline Protection:** Keep `data/baselines.json` separate from monitored folders with read-only or admin permissions in real deployments.
