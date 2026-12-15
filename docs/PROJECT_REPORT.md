## 1. Introduction

In modern computing systems, the **CIA Triad**—**Confidentiality**, **Integrity**, and **Availability**—forms the core model of cybersecurity:

- **Confidentiality** protects information from unauthorized disclosure.
- **Integrity** guarantees that data and files remain accurate, complete, and unaltered unless modified by an authorized process or user.
- **Availability** ensures authorized users can access systems and data when required.

File integrity monitoring (FIM) is a defensive cybersecurity control focused on verifying that stored files have not been tampered with, corrupted, or unexpectedly removed. Rather than comparing entire files byte-by-byte against duplicate backups (which wastes storage and leaks sensitive content), security engineers generate a fixed-size **cryptographic hash digest** (digital fingerprint) using **SHA-256**. Even a single bit flip—such as changing one character in a firewall rule or configuration parameter—produces a completely different 256-bit digest.

This project implements an educational, transparent, and fully functional SHA-256 File-Integrity Verification application tailored for B.Tech Computer Science students and local lab environments.

> **Complete Source Code (GitHub):** [https://github.com/mayankkyadavvv-ai/File-intregrity-project-](https://github.com/mayankkyadavvv-ai/File-intregrity-project-) — Publicly accessible repository containing all Python source modules ([`src/`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/src)), automated tests ([`tests/`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/tests)), PowerShell CLI script ([`scripts/`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/scripts)), and sample lab files ([`sample_lab_files/`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/sample_lab_files)).

---

## 2. Problem Statement

In local lab and enterprise environments, critical files (such as security policies, application configurations, firewall rule files, and scripts) can be altered by accidental edits, unauthorized users, or malicious software. Without an integrity baseline and comparison mechanism:

1. Administrators cannot immediately tell whether a file's contents are identical to its approved baseline state.
2. Small, subtle modifications (e.g., changing `ALLOW_TELNET=FALSE` to `ALLOW_TELNET=TRUE` or changing a single digit in a threshold) do not necessarily alter file names or visibly break text formatting.
3. Manual execution of command-line hash utilities across multiple files is error-prone and lacks structured baseline persistence, historical audit trails, Expected vs. Unexpected change notes, and formal verification reports.

Therefore, a structured system is needed that relies on a trusted built-in SHA-256 utility (`Get-FileHash`), isolates baseline records from monitored files, detects modifications and missing files accurately, documents whether changes were expected, and generates clear verification reports.

---

## 3. Objectives

1. **Trusted Cryptographic Hashing:** Compute genuine 256-bit (64-hex-character) SHA-256 hashes using Windows PowerShell `Get-FileHash`, explicitly avoiding deprecated algorithms (MD5, SHA-1).
2. **Baseline Isolation & Safety:** Record trusted baseline hashes and metadata in an isolated JSON store (`data/baselines.json`) separated from monitored files, without automatically altering user files or silently overwriting baselines.
3. **Accurate Integrity Verification:** Re-compute current file hashes on demand and compare against stored baselines using constant-time comparison to classify files as Verified, Modified, Missing, or Unreadable/Error.
4. **Expected vs. Unexpected Change Documentation:** Directly fulfill the official college lab requirement by recording whether detected changes were authorized/expected or unexpected.
5. **Audit History & Reporting:** Maintain a persistent CSV log (`data/activity_history.csv`) and export structured verification reports (`.txt` and printable `.html`) with complete hashes, timestamps, and conclusions.
6. **Accessible Desktop Interface:** Provide a clean, responsive dark-themed Tkinter dashboard suitable for interactive demonstration and viva defense.

---

## 4. Scope of the Project

### In Scope
- Authorized local file-integrity monitoring on **Windows 11** across multiple file formats (`.txt`, `.ini`, `.conf`, `.md`, `.csv`, `.json`, binary files, etc.).
- Read-only SHA-256 computation via **Windows PowerShell `Get-FileHash`**.
- Interactive desktop GUI (**Dashboard**, **Monitor & Verify**, **Activity History**, **Security & Guide**) plus a standalone PowerShell CLI script (`scripts/verify_lab_files.ps1`).
- Single-file and batch verification reporting (`.txt` and `.html`).
- Practical validation across Normal, Modified (Expected and Unexpected), and Missing file scenarios.

### Out of Scope
- Kernel-level real-time filesystem driver hooks or background Windows service daemons.
- Network-wide centralized agent deployment or SIEM integration.
- Automated remediation/restoration of altered files (modifying user files automatically is explicitly avoided for safety).
- Attribution of *which user or process* modified a file (cryptographic hashes prove *whether* content changed, not *who* changed it).

---

## 5. Existing System

In manual or basic workflows without a dedicated verification system:

- **Visual / Timestamp Inspection:** Relying on file size or "Date Modified" timestamps in Windows Explorer is unreliable because timestamps can be spoofed and single-character edits (e.g., `15` → `10`) preserve identical file size.
- **Ad-Hoc CLI Hashing:** Running `Get-FileHash` manually in PowerShell prints hashes on screen, but users must manually copy-paste 64-character strings, compare characters by eye, and maintain ad-hoc spreadsheets with no built-in change documentation or history.
- **Legacy Algorithms (MD5 / SHA-1):** Older checksum scripts still rely on MD5 or SHA-1, both of which have known practical collision attacks and are unsuitable for security verification.
- **Heavyweight Enterprise FIM Suites:** Commercial tools (such as Tripwire Enterprise or OSSEC/Wazuh) require complex server infrastructure, databases, or administrative agents beyond the scope of a 2nd-year B.Tech cybersecurity lab.

---

## 6. Proposed System

The proposed system bridges the gap between raw command-line utilities and heavyweight enterprise suites by wrapping Windows PowerShell's trusted `Get-FileHash` inside a lightweight, modular Python desktop application:

- **Zero External Runtime Dependencies:** Uses Python 3.14 built-in libraries (`tkinter`, `subprocess`, `json`, `csv`, `hmac`, `html`, `pathlib`) + Windows PowerShell 5.1.
- **Strict Separation of Duties:** Monitored lab files reside in `sample_lab_files/` (or any selected local path), while baselines (`data/baselines.json`), activity logs (`data/activity_history.csv`), and reports (`reports/`) live in separate folders.
- **Explicit Change Documentation:** Integrates Expected vs. Unexpected classification and explanation fields directly into the verification workflow, activity history, and reports.
- **Safe Non-Destructive Operation:** Never modifies monitored files, prompts before overwriting an existing baseline or removing monitoring, and uses unique non-colliding filenames when saving reports.

---

## 7. Technologies Used

| Component | Technology / Tool | Purpose in Project |
| :--- | :--- | :--- |
| **Operating System** | Microsoft Windows 11 Home Single Language (Build `26300`) | Target host OS and execution platform |
| **Primary Hashing Utility** | Windows PowerShell `5.1.26100.9818` (`Get-FileHash` v`3.1.0.0`) | Authentic read-only SHA-256 digest computation |
| **Hashing Algorithm** | SHA-256 (FIPS 180-4, 256-bit / 64 hex chars) | Collision-resistant file fingerprinting |
| **Programming Language** | Python `3.14.7` (Standard Library) | Application logic, orchestration, and testing |
| **GUI Framework** | `tkinter` / `ttk` (`TkVersion: 9.0`) | Desktop cybersecurity dashboard and views |
| **Data Storage** | JSON (`baselines.json`) & CSV (`activity_history.csv`) | Lightweight persistent storage without a database server |
| **Report Output** | Plain Text (`.txt`) & Printable HTML (`.html`) | Portable verification reports (convertible to PDF) |
| **Testing Framework** | Python `unittest` (42 automated tests) | Regression, security, and GUI workflow verification |

---

## 8. System Requirements

### Hardware Requirements (Minimum / Tested)
- **Processor:** 64-bit x86/x64 dual-core processor (or higher)
- **RAM:** 4 GB minimum (8 GB recommended)
- **Storage:** 100 MB free disk space for source code, baseline records, logs, and reports
- **Display:** 1280×720 or higher resolution (DPI-aware scaling supported)

### Software Requirements
- **Operating System:** Windows 10 / Windows 11 with Windows PowerShell 5.1 (`Get-FileHash`)
- **Python:** Python 3.10+ (developed and verified on **Python 3.14.7** with **Tk 9.0**)
- **Optional Browser:** Microsoft Edge or Google Chrome (for viewing/printing `.html` reports to PDF)

---

## 9. System Architecture

The system follows a clean layered modular architecture separating the UI, verification engine, persistence layer, and PowerShell hashing engine:

```text
+-----------------------------------------------------------------------------+
|                        DESKTOP USER INTERFACE (src/gui.py)                  |
|   [ Dashboard ]     [ Monitor & Verify ]     [ Activity History ]   [ Guide ] |
+------------------------------------+----------------------------------------+
                                     |
         +---------------------------+---------------------------+
         |                           |                           |
         v                           v                           v
+-------------------+     +---------------------+     +-----------------------+
| Baseline Manager  |     | Integrity Verifier  |     | Report Generator      |
| baseline_store.py |     | verifier.py         |     | report_generator.py   |
+--------+----------+     +----------+----------+     +-----------+-----------+
         |                           |                            |
         |                           v                            v
         |                +---------------------+     +-----------------------+
         |                | SHA-256 Hash Engine |     | reports/*.txt / .html |
         |                | hasher.py           |     +-----------------------+
         |                +----------+----------+
         |                           |
         v                           v
+-------------------+     +---------------------+     +-----------------------+
| data/             |     | PowerShell 5.1      |     | History Logger        |
| baselines.json    |     | Get-FileHash -SHA256|     | history_logger.py     |
+-------------------+     +----------+----------+     | data/activity_history |
                                     |                +-----------------------+
                                     v (Read-Only)
                          +---------------------+
                          | Monitored Lab Files |
                          | sample_lab_files/   |
                          +---------------------+
```

### Key Architectural Security Boundaries
1. **Read-Only Access:** `hasher.py` passes the target file path via an environment variable (`FIV_TARGET_FILE`) and `-LiteralPath` into `powershell.exe`, preventing command-injection bugs and never writing to monitored files.
2. **Baseline Separation:** `data/baselines.json` is stored outside `sample_lab_files/`, and `BaselineStore` blocks attempts to monitor the baseline file itself.
3. **Constant-Time Digest Comparison:** `verifier.py` uses `hmac.compare_digest` on normalized 64-character digests.

---

## 10. Working Methodology

1. **File Selection & Metadata Inspection:** The user selects any file via the GUI browser (or loads a path). `get_file_metadata()` extracts file name, canonical path, byte size, and last modification timestamp without opening file contents for display.
2. **Baseline Generation:** When the user clicks **Generate & Save Baseline Hash**, `compute_sha256()` invokes `Get-FileHash -LiteralPath ... -Algorithm SHA256`, validates the 64-character hex output, and stores the baseline record in `data/baselines.json`. If a baseline already exists for that path, explicit confirmation is requested before overwriting.
3. **Integrity Verification:** When the user clicks **Verify File Integrity** (or **Verify All Monitored Files**), `IntegrityVerifier` looks up the saved baseline, checks if the file exists, re-computes its current SHA-256 digest via `Get-FileHash`, and compares both hashes:
   - Equal → `INTEGRITY VERIFIED: Hashes match.`
   - Different → `FILE MODIFIED: Hashes do not match.` (records user's *Expected* vs. *Unexpected* change assessment and explanation)
   - Absent → `FILE MISSING: Original file cannot be found.`
   - Locked/Directory → `VERIFICATION ERROR: Unable to read file.`
4. **History Logging & KPI Update:** Every baseline save, baseline removal, and verification check appends a structured row to `data/activity_history.csv`, updating Dashboard KPIs and the searchable Activity History tab.
5. **Report Export:** Users can export single-file or batch verification reports in `.txt` or printable `.html` format inside `reports/` without overwriting earlier reports.

---

## 11. SHA-256 Algorithm Explanation

**SHA-256 (Secure Hash Algorithm 256-bit)** belongs to the **SHA-2** family standardized by NIST in **FIPS 180-4**. It is a deterministic one-way cryptographic hash function that maps arbitrary-length input data into a fixed **256-bit (32-byte / 64-hexadecimal-character)** digest.

### How SHA-256 Works (High-Level Pipeline)
1. **Preprocessing (Padding & Parsing):**
   - Appends a single `1` bit to the original message, followed by `0` bits until the bit length is congruent to `448 (mod 512)`.
   - Appends the original message length as a 64-bit big-endian integer, making the total length an exact multiple of **512 bits**.
   - Splits the padded input into 512-bit blocks (`M^(1), M^(2), ..., M^(N)`).
2. **Initial Hash Values (`H0`–`H7`):**
   - Initializes eight 32-bit working variables (`a, b, c, d, e, f, g, h`) using the fractional parts of the square roots of the first 8 prime numbers (`2, 3, 5, 7, 11, 13, 17, 19`).
3. **64-Round Compression Function:**
   - Each 512-bit block expands into a 64-entry message schedule (`W_0 ... W_63`).
   - Through **64 iterative rounds**, bitwise operations (`Ch`, `Maj`, `Σ0`, `Σ1`, right rotations, and modular $2^{32}$ additions) mix the message words with 64 fixed round constants (`K_0 ... K_63`, derived from the cube roots of the first 64 primes).
4. **Final Output Digest:**
   - After processing all blocks, the eight 32-bit state registers are concatenated to produce the final 256-bit digest formatted as 64 hexadecimal digits.

### Essential Security Properties
- **Determinism:** Identical file bytes always produce the exact same SHA-256 hash.
- **One-Way (Preimage Resistance):** Infeasible to reconstruct the original file from its 64-character hash.
- **Avalanche Effect:** Flipping even 1 bit changes approximately 50% of the output bits unpredictably.
- **Collision Resistance:** Computationally infeasible ($2^{128}$ work under birthday bound) to find two distinct files with the same SHA-256 hash—unlike broken **MD5** and **SHA-1**.

---

## 12. Implementation

> **GitHub Repository:** [https://github.com/mayankkyadavvv-ai/File-intregrity-project-](https://github.com/mayankkyadavvv-ai/File-intregrity-project-)  
> **Code Folders & Entry Files:** [Application Source (`src/`)](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/src) | [PowerShell Script (`scripts/`)](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/scripts) | [Unit Tests (`tests/`)](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/tests) | [Sample Files (`sample_lab_files/`)](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/sample_lab_files) | [`README.md`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/README.md) | [`run_app.bat`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/run_app.bat)

The project source code is organized into clean, single-responsibility modules inside `src/` and `scripts/` (click any module name below to view the source file directly on GitHub):

- [src/config.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/config.py): Centralizes directory constants (`DATA_DIR`, `SAMPLE_FILES_DIR`, `REPORTS_DIR`), enforces `HASH_ALGORITHM = "SHA256"`, and defines standardized status constants.
- [src/hasher.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/hasher.py): Extracts read-only file metadata via `get_file_metadata()` and executes Windows PowerShell `Get-FileHash -LiteralPath $env:FIV_TARGET_FILE -Algorithm SHA256` inside `compute_sha256()`, validating the 64-character digest and rejecting weak algorithms (`MD5`, `SHA1`).
- [src/baseline_store.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/baseline_store.py): Manages `data/baselines.json` with Windows path-case normalization, self-monitoring prevention, atomic file writes (`tempfile` + `os.replace`), and explicit overwrite protection (`BaselineExistsError`).
- [src/verifier.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/verifier.py): Compares current SHA-256 hashes against stored baselines using `hmac.compare_digest()`, documents Expected vs. Unexpected change notes, and handles missing/unreadable files gracefully.
- [src/history_logger.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/history_logger.py): Logs all baseline and verification events to `data/activity_history.csv` and provides filtered queries and persistent KPI metrics.
- [src/report_generator.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/report_generator.py): Exports single-file and batch verification reports in `.txt` and escaped `.html` formats with non-colliding filenames.
- [src/gui.py](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/src/gui.py): Implements the 4-tab DPI-aware Tkinter desktop dashboard (**Dashboard**, **Monitor & Verify**, **Activity History**, **Security & Guide**) with thread-safe background execution (`threading` + `queue.Queue` + main-thread `root.after` polling) so the UI stays responsive.
- [scripts/verify_lab_files.ps1](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/scripts/verify_lab_files.ps1): Standalone PowerShell script demonstrating direct `Get-FileHash` execution and optional CSV export.

---

## 13. Screenshots

All screenshots below were captured from actual executions of the application and rendered HTML reports during live verification testing:

1. **Cybersecurity Dashboard (Live Monitored Files & Persistent KPIs):**  
   ![Dashboard](screenshots/01_dashboard.png)
2. **Demonstration 1 — Normal File (`INTEGRITY VERIFIED: Hashes match.`):**  
   ![Verified Result](screenshots/02_monitor_verified.png)
3. **Demonstration 2B — Modified File Marked as Unexpected Change (`FILE MODIFIED: Hashes do not match.`):**  
   ![Modified Unexpected Result](screenshots/03_monitor_modified_unexpected.png)
4. **Demonstration 3 — Missing / Renamed File Warning (`FILE MISSING: Original file cannot be found.`):**  
   ![Missing File Result](screenshots/04_monitor_missing.png)
5. **Persistent Activity History & Full SHA-256 Hash Inspector:**  
   ![Activity History](screenshots/05_activity_history.png)
6. **Built-in Security Principles & Lab Guide Tab:**  
   ![Security Guide](screenshots/06_security_guide.png)
7. **Exported Single-File HTML Verification Report:**  
   ![Single HTML Report](screenshots/07_html_single_report.png)
8. **Exported Batch Verification HTML Report (All 4 Lab Files):**  
   ![Batch HTML Report](screenshots/08_html_batch_report.png)

---

## 14. Test Cases and Results

### 14.1 Practical Demonstrations Executed on `sample_lab_files/`

| Demo | Lab File | Modification / Action | Original SHA-256 | Current SHA-256 | Actual Result & Assessment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Demo 1 (Normal)** | `lab_security_policy.txt` | Unchanged after baseline | `161852A80539EEBCC05A3C21DBD4503723282B5275FE4CBB589BA6E2B6FA5C5F` | `161852A80539EEBCC05A3C21DBD4503723282B5275FE4CBB589BA6E2B6FA5C5F` | **`INTEGRITY VERIFIED: Hashes match.`** (`Not Applicable`) |
| **Demo 2A (Modified — Expected)** | `app_settings.ini` | Authorized patch (`Version=1.0.1`, `SessionTimeoutMinutes=10`) | `9A90CC4FA53E03C5D8EB03CB37B39DF84C3ED441D5FD15B50F814178502E6DB9` | `60EA54F9FDF3622E78DA5B862C983CFA5C249BBBB029AEED52672AC180148175` | **`FILE MODIFIED: Hashes do not match.`** (`Expected Change`) |
| **Demo 2B (Modified — Unexpected)** | `firewall_rules.conf` | Unauthorized edit (`ALLOW_TELNET=TRUE`, `ALLOW_GUEST_RDP=TRUE`) | `683906A80B00C22E7EFCD387C81B4E60F0BDD97CAC952EB7B29CE70D08759169` | `9081462FD923010545CA9F55DDD61BB85A303C25D8A5B1B56EEA6088D099A5B1` | **`FILE MODIFIED: Hashes do not match.`** (`Unexpected Change`) |
| **Demo 3 (Missing File)** | `incident_backup_list.txt` | Moved/renamed to `archived/incident_backup_list_renamed.txt` | `2985C0078874DFAF5F4B43E9CD267B3C8907A007F2956A42B89BEA8B01B1B3F8` | `N/A (File Missing)` | **`FILE MISSING: Original file cannot be found.`** (`Unexpected Change`) |

### 14.2 Automated Unit & Integration Test Suite Summary

Running `python -m unittest discover -s tests -v` executed **42 automated tests** across 7 test modules ([`test_structure.py`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/tests/test_structure.py) through [`test_edge_cases.py`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/tests/test_edge_cases.py) in [`tests/`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/tree/main/tests)), covering NIST SHA-256 vectors (`"abc"` and 0-byte empty file), special filename characters, avalanche behavior, MD5/SHA-1 rejection, read-only timestamp preservation, baseline overwrite protection, missing/unreadable error handling, persistent CSV reload, non-overwriting report generation, and sync/async Tkinter GUI workflows. All **42/42 tests passed (`OK`)**.

*(Detailed 12-row test case matrix is archived in [`docs/TEST_CASES_AND_RESULTS.md`](https://github.com/mayankkyadavvv-ai/File-intregrity-project-/blob/main/docs/TEST_CASES_AND_RESULTS.md).)*

---

## 15. Advantages

- **Strong Cryptographic Guarantee:** Relies exclusively on SHA-256 via Windows PowerShell `Get-FileHash`, avoiding weak MD5/SHA-1 hashes.
- **Zero Extra Dependencies or Database Overhead:** Portable across standard Windows 11 Python installations using human-inspectable JSON and CSV storage.
- **Beginner-Friendly & Transparent UI:** Full 64-character selectable hashes, clear color-coded verdicts, and non-destructive baseline safeguards.
- **Directly Satisfies Lab Documentation Requirements:** Built-in Expected vs. Unexpected change classification and automated `.txt`/`.html` audit report generation.
- **Safe Read-Only Design:** Never alters monitored files, never leaks sensitive file contents into logs, and protects existing baselines and reports from silent overwrites.

---

## 16. Limitations

1. **Detection Without Attribution:** SHA-256 hashes confirm *whether* a file changed, not *who* modified it, *which process* wrote to it, or *when* the intermediate change occurred. OS audit logs (e.g., Windows Security Event Logs) are required for attribution.
2. **Baseline Trust Assumption:** If an attacker gains write access to `data/baselines.json`, they could replace a baseline hash to hide tampering; therefore, the baseline file must be protected separately (via NTFS read-only ACLs or offline backup).
3. **On-Demand Verification:** Checks are initiated manually (single-file or batch) rather than running as a continuous kernel-level real-time monitor.
4. **False Positives on Legitimate Updates:** Authorized patches or routine application writes trigger `FILE MODIFIED` until reviewed and documented as an Expected Change or re-baselined after approval.

---

## 17. Future Scope

- **Cryptographic Signing of Baselines:** Sign `data/baselines.json` with HMAC or asymmetric keys so tampering with the baseline file itself is automatically detected.
- **Real-Time Watchdog Monitoring:** Add optional filesystem event listeners to alert immediately when monitored folders change.
- **Recursive Directory Baselines & Exclusion Rules:** Allow monitoring entire lab directories with glob filters (e.g., ignoring temporary cache files).
- **Windows Event Log Correlation:** Link detected `FILE MODIFIED` events with Windows Security Event ID `4663` (Object Access) to aid attribution.

---

## 18. Conclusion

This project successfully designed, implemented, tested, and documented a complete cybersecurity solution for **File-Integrity Verification Using Cryptographic Hashing (SHA-256)** aligned with ABES Engineering College Project No. 14. By combining Windows PowerShell's trusted `Get-FileHash` utility with a modular Python desktop dashboard, isolated JSON baseline storage, persistent CSV audit history, Expected vs. Unexpected change classification, and printable verification reports, the system reliably detects intact, modified, and missing files while preserving user data safety. All practical lab demonstrations and 42 automated tests passed without error.

---

## 19. References

1. National Institute of Standards and Technology (NIST), *FIPS PUB 180-4: Secure Hash Standard (SHS)*, U.S. Department of Commerce, August 2015. [https://csrc.nist.gov/publications/detail/fips/180-4/final](https://csrc.nist.gov/publications/detail/fips/180-4/final)
2. Microsoft Learn, *`Get-FileHash` (`Microsoft.PowerShell.Utility`) Official PowerShell Documentation*. [https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash)
3. Python Software Foundation, *Python 3.14 Standard Library Documentation (`hashlib`, `hmac`, `tkinter`, `json`, `csv`)*. [https://docs.python.org/3/library/](https://docs.python.org/3/library/)
4. ABES Engineering College, Department of Computer Science & Engineering, *Cybersecurity Project Catalog — Project No. 14: File-Integrity Verification*.
5. Project Source Code (GitHub): [https://github.com/mayankkyadavvv-ai/File-intregrity-project-](https://github.com/mayankkyadavvv-ai/File-intregrity-project-)
