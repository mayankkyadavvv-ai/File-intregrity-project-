# Practical Demonstrations, Test Cases & Actual Results

**Project:** File-Integrity Verification Using Cryptographic Hashing (SHA-256)  
**Hashing Utility:** Windows PowerShell `Get-FileHash -Algorithm SHA256`  
**Execution Date:** 2026-11-26

---

## 1. Practical Demonstrations Executed on `sample_lab_files/`

| Demo | Sample Lab File | Action Performed | Original SHA-256 Hash | Current SHA-256 Hash | Actual Result & Change Classification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Demo 1 (Normal File)** | `lab_security_policy.txt` | Baseline saved, then verified unchanged | `161852A80539EEBCC05A3C21DBD4503723282B5275FE4CBB589BA6E2B6FA5C5F` | `161852A80539EEBCC05A3C21DBD4503723282B5275FE4CBB589BA6E2B6FA5C5F` | **`INTEGRITY VERIFIED: Hashes match.`** (`Not Applicable (No Change)`) |
| **Demo 2A (Modified — Expected)** | `app_settings.ini` | Updated `Version=1.0.0 -> 1.0.1` and `SessionTimeoutMinutes=15 -> 10` | `9A90CC4FA53E03C5D8EB03CB37B39DF84C3ED441D5FD15B50F814178502E6DB9` | `60EA54F9FDF3622E78DA5B862C983CFA5C249BBBB029AEED52672AC180148175` | **`FILE MODIFIED: Hashes do not match.`** (`Expected Change`: authorized scheduled maintenance update) |
| **Demo 2B (Modified — Unexpected)** | `firewall_rules.conf` | Tampered `ALLOW_TELNET=TRUE` and `ALLOW_GUEST_RDP=TRUE` | `683906A80B00C22E7EFCD387C81B4E60F0BDD97CAC952EB7B29CE70D08759169` | `9081462FD923010545CA9F55DDD61BB85A303C25D8A5B1B56EEA6088D099A5B1` | **`FILE MODIFIED: Hashes do not match.`** (`Unexpected Change`: unauthorized security rule modification) |
| **Demo 3 (Missing File)** | `incident_backup_list.txt` | Moved & renamed to `archived/incident_backup_list_renamed.txt` | `2985C0078874DFAF5F4B43E9CD267B3C8907A007F2956A42B89BEA8B01B1B3F8` | `N/A (File Missing)` | **`FILE MISSING: Original file cannot be found.`** (`Unexpected Change`: file absent from baseline path) |

---

## 2. Formal Functional & Security Test Cases

| Test ID | Test Scenario | Expected Outcome | Actual Outcome | Status |
| :--- | :--- | :--- | :--- | :--- |
| **TC-01** | NIST SHA-256 vector (`"abc"`) via PowerShell `Get-FileHash` | Exact digest `BA7816BF...F20015AD` | Exact match returned | **PASS** |
| **TC-02** | Empty (0-byte) file hashing | Valid SHA-256 (`E3B0C442...7852B855`) | Exact match returned | **PASS** |
| **TC-03** | Special characters in filename (`[test] '1' $demo.txt`) | Safe literal-path hash matching `hashlib` | Exact match returned | **PASS** |
| **TC-04** | Single-character avalanche test (`"Hello World"` vs `"Hello world"`) | Completely distinct 64-char SHA-256 hashes | Distinct digests verified | **PASS** |
| **TC-05** | Disallowed weak algorithms (`MD5`, `SHA1`) | Rejected with `InvalidAlgorithmError` | Raised `InvalidAlgorithmError` | **PASS** |
| **TC-06** | Read-only verification guarantee | File bytes & `st_mtime_ns` remain unaltered | Bytes & timestamp unchanged | **PASS** |
| **TC-07** | Isolated baseline storage (`data/` vs `sample_lab_files/`) | Baselines stored separately from monitored files | Separate directory confirmed | **PASS** |
| **TC-08** | Silent baseline overwrite protection | Blocked unless user explicitly confirms overwrite | Raised `BaselineExistsError` / prompt cancel keeps original | **PASS** |
| **TC-09** | Unreadable / access-denied file handling | Graceful `VERIFICATION ERROR` without crash | Mocked `MonitoredFileAccessError` handled cleanly | **PASS** |
| **TC-10** | Verification without saved baseline | Clear `NoBaselineFoundError` / GUI warning | Clear warning raised | **PASS** |
| **TC-11** | Persistent CSV history & restart reload | KPI totals & activity rows persist across restart | Reloaded `HistoryMetrics` & Treeview rows match | **PASS** |
| **TC-12** | Single & batch report generation (`TXT` & `HTML`) | Non-overwriting files created with escaped HTML & required fields | All 10 live reports generated & unit-tested | **PASS** |

---

## 3. Bugs Found & Fixed During Stage 8

1. **Rapid Same-Second Report Filename Collision (`src/report_generator.py`)**: Two reports exported for the same file within the same second previously resolved to the exact same timestamped path and overwrote the first file. Added `_unique_report_path()` to append `_1`, `_2`, ... automatically so existing reports are never overwritten.
2. **Synchronous `BaselineStore.get_baseline` Error Guards (`src/gui.py`)**: Wrapped `get_baseline` calls in `load_file_metadata`, `on_save_baseline_clicked`, and `on_verify_file_clicked` with `try...except BaselineError` so corrupted JSON shows a clean modal error rather than an uncaught Tkinter callback exception.
3. **Stale History Selection Detail Panel (`src/gui.py`)**: Cleared `var_hist_orig_hash`, `var_hist_curr_hash`, and `var_hist_summary` whenever `refresh_history()` reloads or filters rows.
