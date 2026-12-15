"""Verification report generator (.txt and printable .html) for integrity checks.

Includes all required fields:
- Project title
- File name (and path)
- Original SHA-256 hash
- Current SHA-256 hash
- Verification result
- Date and time
- Expected vs. Unexpected classification & explanation
- Security conclusion
"""

from __future__ import annotations

import html
import re
from datetime import datetime
from pathlib import Path

from src import config, verifier

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SUPPORTED_FORMATS = ("txt", "html")


def _sanitize_filename_stem(name: str) -> str:
    cleaned = _SAFE_NAME_RE.sub("_", name).strip("._")
    return cleaned[:48] or "file"


def _status_badge_style(result: verifier.VerificationResult) -> tuple[str, str]:
    if result.is_verified:
        return ("#14532D", "#86EFAC")
    if result.is_modified:
        return ("#78350F", "#FDE68A")
    return ("#7F1D1D", "#FCA5A5")


def build_single_report_text(result: verifier.VerificationResult) -> str:
    """Format one VerificationResult as a structured plain-text audit report."""
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    current_size = (
        f"{result.current_size_bytes} bytes"
        if result.current_size_bytes is not None
        else "N/A"
    )
    lines = [
        "=" * 78,
        f"PROJECT TITLE       : {config.PROJECT_TITLE}",
        f"INSTITUTION         : {config.PROJECT_SUBTITLE}",
        f"HASHING UTILITY     : {result.utility} ({result.algorithm})",
        f"REPORT GENERATED AT : {generated_at}",
        "=" * 78,
        "",
        "1. FILE DETAILS",
        "-" * 78,
        f"File Name           : {result.file_name}",
        f"File Path           : {result.file_path}",
        f"Baseline Size       : {result.baseline_size_bytes} bytes",
        f"Current Size        : {current_size}",
        f"Baseline Saved At   : {result.baseline_created_at}",
        f"Verification Time   : {result.verified_at}",
        "",
        "2. CRYPTOGRAPHIC HASH COMPARISON (SHA-256)",
        "-" * 78,
        f"Original SHA-256    : {result.original_hash}",
        f"Current SHA-256     : {result.current_hash}",
        "",
        "3. VERIFICATION RESULT & CHANGE ASSESSMENT",
        "-" * 78,
        f"Verification Result : {result.status}",
        f"Change Expectation  : {result.change_expectation}",
        f"Explanation         : {result.explanation}",
        "",
        "4. CONCLUSION & SECURITY NOTES",
        "-" * 78,
        result.conclusion,
        "",
        "Security Reminder:",
        "- Cryptographic hashes detect whether data changed, not who modified the file.",
        "- Baseline files must be stored separately and protected from unauthorized edits.",
        "=" * 78,
    ]
    return "\n".join(lines) + "\n"


def build_single_report_html(result: verifier.VerificationResult) -> str:
    """Format one VerificationResult as a clean, printable HTML/PDF-ready report."""
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    bg_color, fg_color = _status_badge_style(result)
    current_size = (
        f"{result.current_size_bytes} bytes"
        if result.current_size_bytes is not None
        else "N/A"
    )

    esc = html.escape
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Verification Report - {esc(result.file_name)}</title>
  <style>
    body {{ font-family: "Segoe UI", Arial, sans-serif; background: #f8fafc; color: #0f172a; margin: 32px; }}
    .container {{ max-width: 880px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 28px; }}
    .header {{ border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }}
    .title {{ font-size: 20px; font-weight: 700; margin: 0 0 6px 0; }}
    .subtitle {{ color: #475569; font-size: 13px; margin: 0; }}
    .badge {{ display: inline-block; padding: 8px 14px; border-radius: 6px; font-weight: 700; background: {bg_color}; color: {fg_color}; margin: 10px 0 18px 0; }}
    h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: #0369a1; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 22px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 8px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; font-size: 13px; vertical-align: top; }}
    th {{ width: 220px; color: #475569; font-weight: 600; }}
    .hash {{ font-family: Consolas, monospace; font-size: 12px; word-break: break-all; background: #f1f5f9; padding: 6px 8px; border-radius: 4px; }}
    .conclusion {{ background: #f1f5f9; border-left: 4px solid #0284c7; padding: 12px 14px; font-size: 13px; line-height: 1.5; }}
    .footer {{ margin-top: 22px; font-size: 12px; color: #475569; border-top: 1px solid #e2e8f0; padding-top: 12px; }}
    @media print {{ body {{ background: #ffffff; margin: 0; }} .container {{ border: none; }} }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="title">{esc(config.PROJECT_TITLE)}</div>
      <p class="subtitle">{esc(config.PROJECT_SUBTITLE)} &bull; Utility: {esc(result.utility)} ({esc(result.algorithm)}) &bull; Generated: {esc(generated_at)}</p>
    </div>

    <div class="badge">{esc(result.status)}</div>

    <h2>1. Monitored File Information</h2>
    <table>
      <tr><th>File Name</th><td>{esc(result.file_name)}</td></tr>
      <tr><th>File Path</th><td><code>{esc(result.file_path)}</code></td></tr>
      <tr><th>Verification Date &amp; Time</th><td>{esc(result.verified_at)}</td></tr>
      <tr><th>Baseline Saved At</th><td>{esc(result.baseline_created_at)}</td></tr>
      <tr><th>Baseline / Current Size</th><td>{result.baseline_size_bytes} bytes / {esc(current_size)}</td></tr>
    </table>

    <h2>2. SHA-256 Hash Comparison</h2>
    <table>
      <tr><th>Original SHA-256 Hash</th><td><div class="hash">{esc(result.original_hash)}</div></td></tr>
      <tr><th>Current SHA-256 Hash</th><td><div class="hash">{esc(result.current_hash)}</div></td></tr>
    </table>

    <h2>3. Change Documentation &amp; Conclusion</h2>
    <table>
      <tr><th>Verification Result</th><td><strong>{esc(result.status)}</strong></td></tr>
      <tr><th>Change Classification</th><td>{esc(result.change_expectation)}</td></tr>
      <tr><th>Explanation</th><td>{esc(result.explanation)}</td></tr>
    </table>
    <div class="conclusion">
      <strong>Conclusion:</strong> {esc(result.conclusion)}
    </div>

    <div class="footer">
      <strong>Security Notes:</strong>
      (1) Cryptographic hashes detect whether a file changed, not who modified it.
      (2) Baseline records are stored separately from monitored files and must be protected against unauthorized modification.
    </div>
  </div>
</body>
</html>
"""


def _unique_report_path(out_dir: Path, base_name: str, ext: str) -> Path:
    """Return a non-colliding report file path so existing reports are never overwritten."""
    candidate = out_dir / f"{base_name}.{ext}"
    counter = 1
    while candidate.exists():
        candidate = out_dir / f"{base_name}_{counter}.{ext}"
        counter += 1
    return candidate


def generate_single_report(
    result: verifier.VerificationResult,
    output_dir: str | Path = config.REPORTS_DIR,
    format_type: str = "txt",
) -> Path:
    """Write a single-file integrity verification report to output_dir and return its Path."""
    fmt = format_type.strip().lower()
    if fmt not in _SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported report format '{format_type}'. Choose 'txt' or 'html'."
        )

    out_path_dir = Path(output_dir).resolve()
    out_path_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    stem = _sanitize_filename_stem(Path(result.file_name).stem)
    report_path = _unique_report_path(
        out_path_dir, f"verification_report_{stem}_{stamp}", fmt
    )

    content = (
        build_single_report_text(result)
        if fmt == "txt"
        else build_single_report_html(result)
    )
    report_path.write_text(content, encoding="utf-8")
    return report_path


def generate_batch_report(
    results: list[verifier.VerificationResult],
    output_dir: str | Path = config.REPORTS_DIR,
    format_type: str = "txt",
) -> Path:
    """Write a combined verification report for a batch of monitored files."""
    if not results:
        raise ValueError("Cannot generate a batch report from an empty result list.")

    fmt = format_type.strip().lower()
    if fmt not in _SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported report format '{format_type}'. Choose 'txt' or 'html'."
        )

    out_path_dir = Path(output_dir).resolve()
    out_path_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = _unique_report_path(
        out_path_dir, f"batch_verification_report_{stamp}", fmt
    )
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    verified_cnt = sum(1 for r in results if r.is_verified)
    modified_cnt = sum(1 for r in results if r.is_modified)
    missing_cnt = sum(1 for r in results if r.is_missing)
    error_cnt = sum(1 for r in results if r.is_error)

    if fmt == "txt":
        lines = [
            "=" * 84,
            f"PROJECT TITLE       : {config.PROJECT_TITLE}",
            f"INSTITUTION         : {config.PROJECT_SUBTITLE}",
            f"HASHING UTILITY     : {config.PRIMARY_HASHING_UTILITY} ({config.HASH_DISPLAY_NAME})",
            f"REPORT GENERATED AT : {generated_at}",
            f"SUMMARY             : Total={len(results)} | Verified={verified_cnt} | Modified={modified_cnt} | Missing={missing_cnt} | Errors={error_cnt}",
            "=" * 84,
            "",
        ]
        for idx, res in enumerate(results, start=1):
            lines.extend(
                [
                    f"[{idx}] {res.file_name}",
                    f"    File Path          : {res.file_path}",
                    f"    Verification Time  : {res.verified_at}",
                    f"    Result             : {res.status}",
                    f"    Change Expectation : {res.change_expectation}",
                    f"    Original SHA-256   : {res.original_hash}",
                    f"    Current SHA-256    : {res.current_hash}",
                    f"    Explanation        : {res.explanation}",
                    f"    Conclusion         : {res.conclusion}",
                    "-" * 84,
                ]
            )
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return report_path

    esc = html.escape
    rows_html = []
    for res in results:
        bg_color, fg_color = _status_badge_style(res)
        rows_html.append(
            f"""
      <tr>
        <td><strong>{esc(res.file_name)}</strong><br><small><code>{esc(res.file_path)}</code></small></td>
        <td><span style="display:inline-block;padding:4px 8px;border-radius:4px;background:{bg_color};color:{fg_color};font-weight:700;font-size:12px;">{esc(res.status)}</span></td>
        <td>{esc(res.change_expectation)}<br><small>{esc(res.explanation)}</small></td>
        <td><div class="hash"><strong>Orig:</strong> {esc(res.original_hash)}<br><strong>Curr:</strong> {esc(res.current_hash)}</div></td>
        <td>{esc(res.verified_at)}</td>
      </tr>"""
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Batch Integrity Verification Report</title>
  <style>
    body {{ font-family: "Segoe UI", Arial, sans-serif; background: #f8fafc; color: #0f172a; margin: 28px; }}
    .container {{ max-width: 1120px; margin: 0 auto; background: #ffffff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 26px; }}
    h1 {{ font-size: 20px; margin: 0 0 6px 0; }}
    .sub {{ color: #475569; font-size: 13px; margin: 0 0 16px 0; }}
    .summary {{ background: #f1f5f9; padding: 12px 14px; border-radius: 6px; margin-bottom: 18px; font-size: 14px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; padding: 10px 8px; border-bottom: 1px solid #e2e8f0; font-size: 12px; vertical-align: top; }}
    th {{ background: #0f172a; color: #f8fafc; }}
    .hash {{ font-family: Consolas, monospace; font-size: 11px; word-break: break-all; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>{esc(config.PROJECT_TITLE)} — Batch Verification Report</h1>
    <p class="sub">{esc(config.PROJECT_SUBTITLE)} &bull; Generated: {esc(generated_at)}</p>
    <div class="summary">
      <strong>Total Checked:</strong> {len(results)} &nbsp;|&nbsp;
      <strong>Verified:</strong> {verified_cnt} &nbsp;|&nbsp;
      <strong>Modified:</strong> {modified_cnt} &nbsp;|&nbsp;
      <strong>Missing:</strong> {missing_cnt} &nbsp;|&nbsp;
      <strong>Errors:</strong> {error_cnt}
    </div>
    <table>
      <thead>
        <tr>
          <th>File</th>
          <th>Verification Result</th>
          <th>Change Documentation</th>
          <th>SHA-256 Hashes</th>
          <th>Checked At</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>
</body>
</html>
"""
    report_path.write_text(html_doc, encoding="utf-8")
    return report_path
