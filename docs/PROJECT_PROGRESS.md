# Project Execution Progress Tracker

**Project**: File-Integrity Verification Using Cryptographic Hashing (SHA-256)  
**Institution**: ABES Engineering College — B.Tech CSE (Cybersecurity Domain, Project No. 14)

| Stage | Description | Status | Notes |
| :---: | :--- | :--- | :--- |
| 1 | Requirement analysis and environment inspection | **Completed** | PDF analyzed; Windows 11, PS 5.1 `Get-FileHash`, Python 3.14.7 & Tkinter 9.0 verified |
| 2 | Project architecture and folder structure | **Completed** | Isolated directory tree, `src/config.py`, `docs/ARCHITECTURE.md`, and stage tests verified |
| 3 | SHA-256 hashing implementation | **Completed** | `src/hasher.py` (PowerShell `Get-FileHash`), `scripts/verify_lab_files.ps1`, and Stage 3 tests verified |
| 4 | Baseline creation and storage | **Completed** | `src/baseline_store.py` (isolated JSON store, atomic write, overwrite guard) & Stage 4 tests verified |
| 5 | File-integrity verification and comparison | **Completed** | `src/verifier.py` (Verified/Modified/Missing/Error + Expected/Unexpected notes) & Stage 5 tests verified |
| 6 | User interface and dashboard | **Completed** | `src/gui.py` (Tkinter/ttk dashboard, verifier, guide), `run_app.bat` & Stage 6 tests verified |
| 7 | Activity history and report generation | **Completed** | `src/history_logger.py`, `src/report_generator.py`, GUI tab/export integration & Stage 7 tests verified |
| 8 | Practical testing and bug fixing | **Completed** | Demos 1, 2A, 2B, 3 executed on `sample_lab_files/`; 3 edge-case fixes & 41 tests verified |
| 9 | Screenshots and technical documentation | **Completed** | 8 real screenshots in `docs/screenshots/`; 23-section `PROJECT_REPORT.md/.html/.pdf` (20 pages) verified |
| 10 | PowerPoint presentation and viva preparation | **Completed** | 12-slide `File_Integrity_Verification_Presentation.pptx`, 35 Viva Q&As & 2-min script verified |
| 11 | Final quality audit and project delivery | **Completed** | `README.md`, deliverable check, PowerShell script & all 41 tests audited and verified |
