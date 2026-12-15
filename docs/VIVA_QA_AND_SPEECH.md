# Viva Preparation Guide & 2-Minute Spoken Script

**Project Title:** File-Integrity Verification Using Cryptographic Hashing (SHA-256)  
**Institution:** ABES Engineering College — B.Tech CSE (Cybersecurity Domain, Project No. 14)

---

## Part A: Confident 2-Minute Spoken Explanation (For Faculty Evaluation)

> *Tip: Speak slowly and clearly (~250 words takes ~1 minute 50 seconds at a natural pace).*

"Good morning/afternoon respected faculty members. My name is `[Your Name]`, and my Cybersecurity project is titled **'File-Integrity Verification Using Cryptographic Hashing (SHA-256)'**, aligned with official project number 14.

In any computer system, critical files such as security policies, firewall configurations, and application settings can be altered accidentally, by unauthorized users, or by malware. Simply checking file size or modification timestamps is unreliable because timestamps can be changed and minor edits often keep the exact same file size.

To solve this, our project uses **SHA-256 cryptographic hashing**, which generates a unique 64-character digital fingerprint for a file. Because of the **avalanche effect**, changing even a single character produces a completely different hash.

For authentic hashing, our application invokes Windows 11's built-in **PowerShell `Get-FileHash -Algorithm SHA256`** utility in strictly read-only mode through a clean Python `tkinter` desktop dashboard. We intentionally prohibit weak algorithms like MD5 and SHA-1.

When a user selects a file, the system saves its original SHA-256 fingerprint into an **isolated JSON baseline store (`data/baselines.json`)**, separated from the monitored files, with overwrite protection so baselines are never silently replaced. During verification, the current hash is recomputed and compared using constant-time comparison to report whether the file is **`INTEGRITY VERIFIED`**, **`FILE MODIFIED`**, or **`FILE MISSING`**.

In line with our lab task, every detected change can be documented as an **Expected Change** or **Unexpected Change**, logged persistently in **`data/activity_history.csv`**, and exported as a plain-text or HTML verification report.

Importantly, while SHA-256 proves *whether* a file changed, it does not identify *who* changed it, and baselines themselves must be protected from unauthorized modification. Thank you—I would now be happy to run a live demonstration and answer your questions."

---

## Part B: 35 Viva Questions & Beginner-Friendly Answers

### Section 1: Core Cybersecurity & Hashing Concepts

**1. What is cybersecurity?**  
Cybersecurity is the practice of protecting computer systems, networks, programs, and digital data from unauthorized access, modification, theft, or disruption.

**2. What is the CIA Triad, and where does our project fit?**  
The CIA Triad stands for **Confidentiality** (keeping secrets private), **Integrity** (keeping data accurate and untampered), and **Availability** (keeping systems accessible). Our project directly enforces **Integrity** by detecting unauthorized or unintended file modifications.

**3. What is file integrity?**  
File integrity means that a file remains complete, accurate, and identical to its trusted original state—without unauthorized edits, corruption, or unexpected deletion.

**4. What is hashing?**  
Hashing is the process of passing input data of any size through a mathematical algorithm (a hash function) to produce a fixed-length string called a **hash value** or **digest**.

**5. What is a cryptographic hash?**  
A cryptographic hash is a specialized one-way hash function designed with strong security properties: it is deterministic, fast to compute, infeasible to reverse (preimage resistant), collision resistant, and sensitive to tiny input changes (avalanche effect).

**6. What is the difference between encryption and hashing?**  
- **Encryption** is **two-way**: plaintext is scrambled using a key into ciphertext and can be decrypted back to the original data with the right key (used for *Confidentiality*).
- **Hashing** is **one-way**: data is compressed into a fixed-length fingerprint and cannot be decrypted back to the original file (used for *Integrity* and password verification).

**7. What is SHA-256?**  
**SHA-256** (Secure Hash Algorithm 256-bit) is a cryptographic hash function in the SHA-2 family standardized by NIST (FIPS 180-4). Regardless of whether a file is 0 bytes or 1 GB, SHA-256 always outputs a **256-bit (32-byte)** digest represented as **64 hexadecimal characters**.

**8. Why is SHA-256 used instead of MD5 or SHA-1?**  
**MD5** (128-bit) and **SHA-1** (160-bit) have known mathematical collision vulnerabilities where attackers can craft two different files with the same hash. SHA-256 has no known practical collision attacks and is industry standard. Our code explicitly blocks MD5 and SHA-1.

**9. What is a hash collision?**  
A hash collision happens when two different inputs produce the exact same hash output. While collisions theoretically exist because infinite inputs map to finite 256-bit outputs (Pigeonhole Principle), finding one for SHA-256 requires roughly $2^{128}$ operations, which is computationally infeasible.

**10. What is preimage resistance?**  
Preimage resistance means that given only a SHA-256 hash value `H`, it is practically impossible to find the original file content `M` that generated `H`.

**11. Why does a small change in a file produce a completely different hash?**  
This is called the **avalanche effect**. Through 64 rounds of bitwise mixing, rotations, and modular additions in SHA-256, flipping a single bit causes roughly half of all 256 output bits to flip unpredictably. For example, changing `Hello World` to `Hello world` yields two completely unrelated 64-character hashes.

**12. Does a larger file produce a longer SHA-256 hash?**  
No. Whether a file is empty (0 bytes) or several gigabytes, its SHA-256 digest is always fixed at **256 bits (64 hexadecimal characters)**.

---

### Section 2: File-Integrity Monitoring & Security Principles

**13. What is a baseline hash?**  
A baseline hash is the trusted SHA-256 digest recorded when a file is known to be clean and approved. Future verification checks compare the current hash against this saved baseline.

**14. Why do we store baselines separately from monitored files?**  
If baselines were saved inside the same folder as monitored lab files, anyone tampering with or deleting that folder could easily alter or delete the baseline too. Keeping `data/baselines.json` isolated makes tampering easier to detect and protect with separate permissions.

**15. What happens if someone alters `data/baselines.json`? How should it be protected?**  
If an attacker modifies the baseline file itself to match a tampered file, verification will falsely report `INTEGRITY VERIFIED`. Therefore, in real deployments, the baseline store must be protected using strict NTFS read-only permissions, separate admin ownership, offline backups, or cryptographic signatures (HMAC).

**16. What are false positives in file-integrity verification?**  
A false positive occurs when the system flags `FILE MODIFIED` due to a legitimate, authorized change—such as a software update, planned configuration edit, or normal log growth—rather than an attack. That is why our application documents **Expected Change** vs. **Unexpected Change**.

**17. Why does our project document Expected vs. Unexpected changes?**  
Our official college project task specifically states: *"Document any changes and explain whether they were expected."* Recording an explanation alongside each check distinguishes benign maintenance from potential security incidents.

**18. What are the limitations of file-integrity verification?**  
1. **No user attribution:** Hashes detect *what* changed, not *who* or *which process* made the change.
2. **Baseline trust dependency:** The baseline file itself must be protected from tampering.
3. **On-demand checks:** Manual/scheduled scans detect changes at check time rather than blocking edits in real time.
4. **Legitimate edits trigger alerts:** Authorized changes must be reviewed and re-baselined manually.

**19. Can file-integrity verification tell us *who* modified a file?**  
No. A SHA-256 hash only verifies data state. To find out *who* modified a file and *when*, administrators must inspect Operating System audit logs (such as Windows Security Event Logs) and file-access permissions.

**20. Why not just compare file size and "Date Modified" timestamps instead of hashing?**  
File sizes can stay identical even if characters are swapped (e.g., changing `15` to `10` or `FALSE` to `TRUE`—Wait: `FALSE` is 5 chars and `TRUE` is 4, while changing `10.10.20.0` to `10.10.99.0` keeps exact byte count!), and filesystem timestamps can be modified easily. Cryptographic hashing checks every single bit of file content.

---

### Section 3: Architecture, Implementation & Live Demo Defense

**21. How does our project work step-by-step?**  
1. Select a file via the GUI (`Monitor & Verify`) and inspect its read-only metadata.
2. Generate its SHA-256 hash using Windows PowerShell `Get-FileHash`.
3. Save the original hash as a baseline in `data/baselines.json`.
4. Later, run verification: re-hash the file and compare against the saved baseline.
5. Display `INTEGRITY VERIFIED`, `FILE MODIFIED`, or `FILE MISSING`, log the event to `data/activity_history.csv`, and optionally export a `.txt` or `.html` report.

**22. Which primary hashing utility does our project use, and why?**  
We use **Windows PowerShell `Get-FileHash -Algorithm SHA256`**, a built-in, trusted Microsoft utility on Windows 11. Using an existing standard utility fulfills the official lab task and prevents errors from custom crypto implementations. We also verified 100% digest parity against Python's `hashlib.sha256`.

**23. Does running `Get-FileHash` modify the user's file or its timestamp?**  
No. It opens the file strictly in read-only mode. We also wrote an automated unit test (`test_hashing_does_not_modify_file_or_timestamp`) verifying both file bytes and nanosecond modification timestamp (`st_mtime_ns`) stay identical.

**24. Why does `src/hasher.py` pass the file path via an environment variable (`FIV_TARGET_FILE`) and `-LiteralPath`?**  
Passing paths inside an interpolated command string can break or cause command-injection bugs if a filename contains spaces, quotes (`'`), `$`, or square brackets (`[1]`). Using `$env:FIV_TARGET_FILE` with `-LiteralPath` avoids shell escaping vulnerabilities and wildcard expansion cleanly.

**25. Why do we use `hmac.compare_digest()` in `src/verifier.py`?**  
`hmac.compare_digest()` performs **constant-time string comparison**, which is a standard cybersecurity best practice to avoid timing side-channel leaks when comparing cryptographic digests.

**26. What happens if you try to save a baseline for a file that is already monitored?**  
`BaselineStore.save_baseline()` raises `BaselineExistsError` unless `overwrite=True` is explicitly provided. In the GUI, the user receives a confirmation dialog (`Confirm Baseline Overwrite`) so an approved baseline is never overwritten accidentally.

**27. What happens if a monitored file is moved, renamed, or deleted?**  
`IntegrityVerifier.verify_file()` catches `MonitoredFileNotFoundError` gracefully without crashing and returns **`FILE MISSING: Original file cannot be found.`**, preserving the original baseline hash for investigation.

**28. What happens if a monitored file is locked or unreadable?**  
`IntegrityVerifier` catches `MonitoredFileAccessError` and reports **`VERIFICATION ERROR: Unable to read file.`** cleanly without exposing sensitive file contents or crashing the GUI.

**29. Why did we use JSON and CSV instead of SQLite, MySQL, or MongoDB?**  
For a lightweight desktop lab tool, JSON (`baselines.json`) and CSV (`activity_history.csv`) require zero database setup, use built-in Python libraries (`json`, `csv`), are human-readable for academic evaluation, and keep the architecture simple and transparent.

**30. How does the GUI prevent freezing when hashing multiple files?**  
`FileIntegrityApp._run_background_task()` runs PowerShell `Get-FileHash` on a background worker thread and schedules UI updates back onto the Tkinter main thread using `root.after(0, ...)`.

**31. What are the 4 main screens (tabs) of our application?**  
1. **Dashboard**: Project summary, 4 persistent KPI cards, Monitored Files table, Recent Activities log, and Batch Verify / Export buttons.
2. **Monitor & Verify**: File browser & metadata view, SHA-256 preview, baseline saver, change documentation inputs, color-coded result banner, full 64-char hash comparison, and report exporter.
3. **Activity History**: Searchable, filterable persistent audit log with full hash inspection.
4. **Security & Guide**: Summary of SHA-256 principles, baseline protection, attribution limits, and demo steps.

**32. How do we prevent new reports from overwriting old reports?**  
`report_generator._unique_report_path()` checks if the timestamped filename already exists in `reports/` and automatically appends `_1`, `_2`, etc., guaranteeing earlier audit evidence is never overwritten.

**33. What are the 3 practical demonstrations we performed to validate our project?**  
- **Demo 1 (Normal File):** Verified untouched `lab_security_policy.txt` → hashes matched (`INTEGRITY VERIFIED`).
- **Demo 2 (Modified File):** Updated `app_settings.ini` (*Expected Change*) and tampered with `firewall_rules.conf` enabling Telnet/Guest RDP (*Unexpected Change*) → both detected (`FILE MODIFIED`).
- **Demo 3 (Missing File):** Moved/renamed `incident_backup_list.txt` → detected (`FILE MISSING`).

**34. Can we verify your application without the GUI if needed?**  
Yes! We included a standalone PowerShell script (`scripts/verify_lab_files.ps1`) that runs `Get-FileHash -Algorithm SHA256` directly on any file or folder from the terminal and optionally exports a CSV table.

**35. How did you verify that your code actually works without bugs?**  
Besides live practical demonstrations on sample lab files, we built a **42-test automated `unittest` suite** (`tests/test_structure.py` through `tests/test_edge_cases.py`) covering NIST SHA-256 vectors (`"abc"` and empty file), edge-case filenames, weak algorithm rejection, overwrite guards, missing/unreadable error paths, CSV persistence across restarts, report HTML escaping, and GUI workflows, all passing 42/42.
