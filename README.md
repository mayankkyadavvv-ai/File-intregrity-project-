# File-Integrity Verification Using Cryptographic Hashing (SHA-256)

**Institution:** ABES Engineering College, Ghaziabad — B.Tech CSE (Cybersecurity Domain)  
**Official Project Reference:** Project No. 14 — *File-Integrity Verification*  
**Objective:** *"Use an existing file-integrity or hashing utility to record and compare hashes of selected lab files. Document any changes and explain whether they were expected."*

---

## Key Features

- **Authentic SHA-256 Hashing Engine**: Invokes **Windows PowerShell `Get-FileHash -Algorithm SHA256`** in strictly read-only mode (MD5 and SHA-1 are blocked).
- **Isolated Baseline Storage (`data/baselines.json`)**: Keeps original SHA-256 fingerprints separate from monitored files, uses atomic file writes, and prompts before overwriting any existing baseline.
- **Accurate Integrity Comparison**: Classifies verification checks into:
  - `INTEGRITY VERIFIED: Hashes match.`
  - `FILE MODIFIED: Hashes do not match.`
  - `FILE MISSING: Original file cannot be found.`
  - `VERIFICATION ERROR: Unable to read file.`
- **Expected vs. Unexpected Change Documentation**: Records whether a detected change was authorized/expected or unexpected alongside operator notes.
- **Persistent Activity History (`data/activity_history.csv`)**: Searchable, filterable audit log with persistent Dashboard KPIs across restarts.
- **Report Export (`reports/`)**: Generates non-overwriting single-file and batch verification reports in `.txt` and printable `.html` formats.
- **Zero External Runtime Dependencies**: Runs natively on Windows 11 with Python 3.10+ (`tkinter`/`ttk`) and Windows PowerShell 5.1.

---

## Project Folder Structure

```text
file-integrity-verifier/
├── README.md
├── run_app.bat                          # One-click Windows GUI launcher
├── requirements-docs.txt                # Optional python-pptx dependency (docs/.venv only)
├── src/
│   ├── __init__.py
│   ├── config.py                        # Paths, SHA-256 settings, status constants
│   ├── hasher.py                        # PowerShell Get-FileHash SHA-256 engine
│   ├── baseline_store.py                # Isolated JSON baseline manager
│   ├── verifier.py                      # Constant-time hash comparison & verdicts
│   ├── history_logger.py                # Persistent CSV activity log & KPIs
│   ├── report_generator.py              # TXT & printable HTML report exporter
│   └── gui.py                           # 4-tab Tkinter/ttk cybersecurity dashboard
├── scripts/
│   └── verify_lab_files.ps1             # Standalone PowerShell Get-FileHash CLI demo
├── sample_lab_files/                    # Authorized local test files for Demos 1–3
├── data/                                # baselines.json & activity_history.csv
├── reports/                             # Exported verification reports
├── tests/                               # 41 automated unittest cases (Stages 2–8)
├── docs/
│   ├── ARCHITECTURE.md                  # System architecture & security boundaries
│   ├── PROJECT_PROGRESS.md              # Stage 1–11 completion record
│   ├── TEST_CASES_AND_RESULTS.md        # Practical demos & 12 formal test cases
│   ├── PROJECT_REPORT.md / .html / .pdf # Complete 23-section college report
│   ├── File_Integrity_Verification_Presentation.pptx  # 12-slide presentation
│   ├── VIVA_QA_AND_SPEECH.md            # 2-min presentation script & 35 Viva Q&As
│   └── screenshots/                     # Real GUI & HTML report screenshots
└── backups/                             # Stage-by-stage backup snapshots
```

---

## How to Run the Application

### Option 1: Launch the Desktop GUI (Recommended)
Double-click `run_app.bat` inside the project folder, **or** run from PowerShell:

```powershell
cd C:\Users\Lenovo\.gemini\antigravity\scratch\file-integrity-verifier
python -m src.gui
```

### Option 2: Run the Standalone PowerShell Script
To demonstrate Windows PowerShell `Get-FileHash` directly in the terminal:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files
```

Optional CSV export:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_lab_files.ps1 -Path .\sample_lab_files -OutCsv .\reports\ps_hashes.csv
```

---

## How to Reproduce the 3 Lab Demonstrations

1. **Demonstration 1 (Normal File):**
   - Open **Monitor & Verify**, browse to `sample_lab_files/lab_security_policy.txt`, click **Generate & Save Baseline Hash**, then click **Verify File Integrity**.
   - Expected verdict: **`INTEGRITY VERIFIED: Hashes match.`**
2. **Demonstration 2 (Modified File — Expected & Unexpected):**
   - Edit `sample_lab_files/app_settings.ini` (authorized change), choose **Expected Change**, add an explanation, and click **Verify File Integrity**.
   - Edit `sample_lab_files/firewall_rules.conf` (unauthorized tampering), choose **Unexpected Change**, and click **Verify File Integrity**.
   - Expected verdict: **`FILE MODIFIED: Hashes do not match.`**
3. **Demonstration 3 (Missing File):**
   - Move or rename a monitored file after saving its baseline, then run **Verify File Integrity**.
   - Expected verdict: **`FILE MISSING: Original file cannot be found.`**
4. **Export Reports:**
   - Choose `HTML` or `TXT` and click **Generate Report** (or **Export Batch Report** on the Dashboard) to save formatted audit files in `reports/`.

---

## Running the Automated Test Suite

Run all 41 unit and GUI integration tests:

```powershell
cd C:\Users\Lenovo\.gemini\antigravity\scratch\file-integrity-verifier
python -m unittest discover -s tests -v
```

---

## Security & Academic Notes

- **SHA-256 Only:** Weak hashing algorithms (`MD5`, `SHA-1`) are explicitly disabled.
- **Detection vs. Attribution:** Cryptographic hashes prove *whether* file content changed since the baseline was created, not *who* modified it (OS audit logs and NTFS ACLs are needed for user attribution).
- **Baseline Protection:** Always store and protect `data/baselines.json` separately from monitored directories with appropriate read-only/admin permissions.
- **Authorized Local Lab Testing Only:** Use only on authorized files within your local test workspace.
