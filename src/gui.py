"""Desktop Cybersecurity Dashboard & UI for File-Integrity Verification (SHA-256).

Built exclusively with Python's standard `tkinter` and `ttk` libraries so it
requires zero external UI dependencies on Windows 11.
"""

from __future__ import annotations

import ctypes
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, TypeVar

from src import (
    baseline_store,
    config,
    hasher,
    history_logger,
    report_generator,
    verifier,
)

T = TypeVar("T")

# Modern dark cybersecurity color palette
COLORS = {
    "bg": "#0F172A",
    "surface": "#1E293B",
    "surface_alt": "#263449",
    "border": "#334155",
    "text": "#F8FAFC",
    "muted": "#94A3B8",
    "accent": "#38BDF8",
    "accent_btn": "#0284C7",
    "accent_btn_hover": "#0369A1",
    "success_bg": "#14532D",
    "success_fg": "#86EFAC",
    "warning_bg": "#78350F",
    "warning_fg": "#FDE68A",
    "danger_bg": "#7F1D1D",
    "danger_fg": "#FCA5A5",
    "neutral_bg": "#1E293B",
    "neutral_fg": "#CBD5E1",
}


def _enable_windows_dpi_awareness() -> None:
    """Keep Tkinter fonts crisp on high-DPI Windows 11 displays."""
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass


class FileIntegrityApp:
    """Main Tkinter desktop controller for File-Integrity Verification (SHA-256)."""

    def __init__(
        self,
        root: tk.Tk | None = None,
        store: baseline_store.BaselineStore | None = None,
        verifier_engine: verifier.IntegrityVerifier | None = None,
        history_store: history_logger.HistoryLogger | None = None,
        reports_dir: Path | None = None,
        sync_mode: bool = False,
    ) -> None:
        config.ensure_directories()
        self.store = store or baseline_store.BaselineStore()
        self.verifier = verifier_engine or verifier.IntegrityVerifier(self.store)
        self.history_logger = history_store or history_logger.HistoryLogger()
        self.reports_dir = Path(reports_dir) if reports_dir else config.REPORTS_DIR
        self.sync_mode = sync_mode

        self.owns_root = root is None
        if root is None:
            _enable_windows_dpi_awareness()
            self.root = tk.Tk()
        else:
            self.root = root

        self.root.title(config.PROJECT_TITLE)
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        win_w = min(1320, max(1120, int(screen_w * 0.88)))
        win_h = min(920, max(820, int(screen_h * 0.88)))
        self.root.geometry(f"{win_w}x{win_h}")
        self.root.minsize(980, 720)
        self.root.configure(bg=COLORS["bg"])

        self._is_busy = False
        self._task_queue: queue.Queue[tuple[str, Any, Callable[[Any], None]]] = queue.Queue()
        self._selected_path: Path | None = None
        self._last_verification_result: verifier.VerificationResult | None = None
        self._last_batch_results: list[verifier.VerificationResult] = []
        self._displayed_history_records: list[history_logger.ActivityRecord] = []

        # Tkinter Variables
        self.var_selected_path = tk.StringVar()
        self.var_meta_name = tk.StringVar(value="-")
        self.var_meta_path = tk.StringVar(value="-")
        self.var_meta_size = tk.StringVar(value="-")
        self.var_meta_modified = tk.StringVar(value="-")
        self.var_meta_baseline = tk.StringVar(value="Not inspected")

        self.var_baseline_notes = tk.StringVar()
        self.var_expectation = tk.StringVar(value=config.CHANGE_EXPECTATION_NONE)
        self.var_explanation = tk.StringVar()
        self.var_report_format = tk.StringVar(value="HTML")

        self.var_history_search = tk.StringVar()
        self.var_history_filter = tk.StringVar(value="ALL")
        self.var_hist_orig_hash = tk.StringVar(value="-")
        self.var_hist_curr_hash = tk.StringVar(value="-")
        self.var_hist_summary = tk.StringVar(
            value="Select any row above to inspect its full SHA-256 hashes and explanation."
        )

        self.var_result_banner = tk.StringVar(
            value="Select a file to inspect metadata, save a baseline, or verify integrity."
        )
        self.var_original_hash = tk.StringVar(value="-")
        self.var_current_hash = tk.StringVar(value="-")
        self.var_result_meta = tk.StringVar(value="Timestamp: -   |   Expectation: -")
        self.var_status_bar = tk.StringVar(
            value=f"Ready | Hashing Utility: {config.PRIMARY_HASHING_UTILITY} ({config.HASH_DISPLAY_NAME})"
        )

        # KPI StringVars
        self.var_kpi_monitored = tk.StringVar(value="0")
        self.var_kpi_verified = tk.StringVar(value="0")
        self.var_kpi_modified = tk.StringVar(value="0")
        self.var_kpi_failures = tk.StringVar(value="0")

        self._action_buttons: list[ttk.Button] = []

        self._configure_styles()
        self._build_layout()
        self.refresh_dashboard()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure("App.TFrame", background=COLORS["bg"])
        style.configure("Card.TFrame", background=COLORS["surface"])
        style.configure(
            "HeaderTitle.TLabel",
            background=COLORS["surface"],
            foreground=COLORS["text"],
            font=("Segoe UI", 16, "bold"),
        )
        style.configure(
            "HeaderSub.TLabel",
            background=COLORS["surface"],
            foreground=COLORS["muted"],
            font=("Segoe UI", 10),
        )
        style.configure(
            "Section.TLabel",
            background=COLORS["surface"],
            foreground=COLORS["accent"],
            font=("Segoe UI", 11, "bold"),
        )
        style.configure(
            "CardBody.TLabel",
            background=COLORS["surface"],
            foreground=COLORS["text"],
            font=("Segoe UI", 10),
        )
        style.configure(
            "Muted.TLabel",
            background=COLORS["surface"],
            foreground=COLORS["muted"],
            font=("Segoe UI", 9),
        )
        style.configure(
            "KpiTitle.TLabel",
            background=COLORS["surface_alt"],
            foreground=COLORS["muted"],
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "KpiValue.TLabel",
            background=COLORS["surface_alt"],
            foreground=COLORS["text"],
            font=("Segoe UI", 20, "bold"),
        )
        style.configure(
            "Accent.TButton",
            background=COLORS["accent_btn"],
            foreground=COLORS["text"],
            font=("Segoe UI", 9, "bold"),
            padding=(12, 6),
            borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[
                ("disabled", COLORS["border"]),
                ("active", COLORS["accent_btn_hover"]),
            ],
            foreground=[("disabled", COLORS["muted"])],
        )
        style.configure(
            "Secondary.TButton",
            background=COLORS["surface_alt"],
            foreground=COLORS["text"],
            font=("Segoe UI", 9),
            padding=(10, 6),
            borderwidth=1,
        )
        style.map(
            "Secondary.TButton",
            background=[("active", COLORS["border"])],
            foreground=[("disabled", COLORS["muted"])],
        )
        style.configure(
            "Danger.TButton",
            background=COLORS["danger_bg"],
            foreground=COLORS["danger_fg"],
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=0,
        )
        style.map(
            "Danger.TButton",
            background=[("active", "#991B1B")],
            foreground=[("disabled", COLORS["muted"])],
        )
        style.configure(
            "Cyber.TNotebook",
            background=COLORS["bg"],
            borderwidth=0,
        )
        style.configure(
            "Cyber.TNotebook.Tab",
            background=COLORS["surface"],
            foreground=COLORS["muted"],
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Cyber.TNotebook.Tab",
            background=[("selected", COLORS["accent_btn"])],
            foreground=[("selected", COLORS["text"])],
        )
        style.configure(
            "Cyber.Treeview",
            background=COLORS["bg"],
            fieldbackground=COLORS["bg"],
            foreground=COLORS["text"],
            rowheight=25,
            font=("Segoe UI", 9),
            borderwidth=0,
        )
        style.configure(
            "Cyber.Treeview.Heading",
            background=COLORS["surface_alt"],
            foreground=COLORS["accent"],
            font=("Segoe UI", 9, "bold"),
            borderwidth=0,
        )
        style.map(
            "Cyber.Treeview",
            background=[("selected", COLORS["accent_btn"])],
            foreground=[("selected", COLORS["text"])],
        )
        style.configure(
            "TEntry",
            fieldbackground=COLORS["bg"],
            foreground=COLORS["text"],
            insertcolor=COLORS["text"],
        )
        style.configure(
            "TCombobox",
            fieldbackground=COLORS["bg"],
            background=COLORS["surface_alt"],
            foreground=COLORS["text"],
            arrowcolor=COLORS["text"],
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", COLORS["bg"])],
            foreground=[("readonly", COLORS["text"])],
            selectbackground=[("readonly", COLORS["bg"])],
            selectforeground=[("readonly", COLORS["text"])],
        )

    def _build_layout(self) -> None:
        outer = ttk.Frame(self.root, style="App.TFrame", padding=10)
        outer.pack(fill="both", expand=True)

        # Header banner (pack right badge first so it never clips)
        header = tk.Frame(
            outer,
            bg=COLORS["surface"],
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            padx=14,
            pady=10,
        )
        header.pack(fill="x", pady=(0, 8))

        badge = tk.Label(
            header,
            text="ALGORITHM: SHA-256",
            bg=COLORS["success_bg"],
            fg=COLORS["success_fg"],
            font=("Consolas", 9, "bold"),
            padx=10,
            pady=5,
        )
        badge.pack(side="right", anchor="center", padx=(12, 0))

        header_left = tk.Frame(header, bg=COLORS["surface"])
        header_left.pack(side="left", fill="x", expand=True)
        ttk.Label(
            header_left,
            text=config.PROJECT_TITLE,
            style="HeaderTitle.TLabel",
        ).pack(anchor="w")
        ttk.Label(
            header_left,
            text=f"{config.PROJECT_SUBTITLE}  •  Read-Only Verification via {config.PRIMARY_HASHING_UTILITY}",
            style="HeaderSub.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        # Main Navigation Tabs
        self.notebook = ttk.Notebook(outer, style="Cyber.TNotebook")
        self.notebook.pack(fill="both", expand=True)

        self.tab_dashboard = ttk.Frame(self.notebook, style="App.TFrame", padding=10)
        self.tab_monitor = ttk.Frame(self.notebook, style="App.TFrame", padding=10)
        self.tab_history = ttk.Frame(self.notebook, style="App.TFrame", padding=10)
        self.tab_guide = ttk.Frame(self.notebook, style="App.TFrame", padding=10)

        self.notebook.add(self.tab_dashboard, text="  Dashboard  ")
        self.notebook.add(self.tab_monitor, text="  Monitor & Verify  ")
        self.notebook.add(self.tab_history, text="  Activity History  ")
        self.notebook.add(self.tab_guide, text="  Security & Guide  ")

        self._build_dashboard_tab()
        self._build_monitor_tab()
        self._build_history_tab()
        self._build_guide_tab()

        # Footer Status Bar
        status_bar = tk.Label(
            outer,
            textvariable=self.var_status_bar,
            bg=COLORS["surface"],
            fg=COLORS["muted"],
            anchor="w",
            padx=10,
            pady=6,
            font=("Segoe UI", 9),
        )
        status_bar.pack(fill="x", pady=(8, 0))

    def _make_card(self, parent: tk.Widget, padding: int = 12) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=COLORS["surface"],
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            padx=padding,
            pady=padding,
        )

    def _build_dashboard_tab(self) -> None:
        # Project description + KPI strip
        desc_card = self._make_card(self.tab_dashboard, padding=12)
        desc_card.pack(fill="x", pady=(0, 10))
        ttk.Label(
            desc_card,
            text=(
                "Monitors selected lab files by storing trusted SHA-256 baseline hashes in an isolated "
                "JSON store (data/baselines.json) and comparing current file hashes on demand to detect "
                "expected or unexpected modifications and missing files."
            ),
            style="CardBody.TLabel",
            wraplength=1060,
            justify="left",
        ).pack(anchor="w")

        # 4 KPI Cards
        kpi_row = ttk.Frame(self.tab_dashboard, style="App.TFrame")
        kpi_row.pack(fill="x", pady=(0, 10))
        kpi_specs = (
            ("TOTAL FILES MONITORED", self.var_kpi_monitored, COLORS["accent"]),
            ("SUCCESSFUL INTEGRITY CHECKS", self.var_kpi_verified, COLORS["success_fg"]),
            ("MODIFIED FILES DETECTED", self.var_kpi_modified, COLORS["warning_fg"]),
            ("VERIFICATION FAILURES", self.var_kpi_failures, COLORS["danger_fg"]),
        )
        for idx, (label_text, var, value_color) in enumerate(kpi_specs):
            card = tk.Frame(
                kpi_row,
                bg=COLORS["surface_alt"],
                highlightthickness=1,
                highlightbackground=COLORS["border"],
                padx=14,
                pady=10,
            )
            card.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 8, 0))
            kpi_row.columnconfigure(idx, weight=1)
            ttk.Label(card, text=label_text, style="KpiTitle.TLabel").pack(anchor="w")
            tk.Label(
                card,
                textvariable=var,
                bg=COLORS["surface_alt"],
                fg=value_color,
                font=("Segoe UI", 22, "bold"),
            ).pack(anchor="w", pady=(4, 0))

        # Action toolbar
        toolbar = ttk.Frame(self.tab_dashboard, style="App.TFrame")
        toolbar.pack(fill="x", pady=(0, 10))

        btn_verify_all = ttk.Button(
            toolbar,
            text="Verify All Monitored Files",
            style="Accent.TButton",
            command=self.on_verify_all_clicked,
        )
        btn_verify_all.pack(side="left")
        self._action_buttons.append(btn_verify_all)

        btn_add_file = ttk.Button(
            toolbar,
            text="Select / Monitor New File",
            style="Secondary.TButton",
            command=lambda: self.notebook.select(self.tab_monitor),
        )
        btn_add_file.pack(side="left", padx=(8, 0))

        btn_inspect_selected = ttk.Button(
            toolbar,
            text="Inspect Selected in Verifier",
            style="Secondary.TButton",
            command=self.on_inspect_selected_baseline,
        )
        btn_inspect_selected.pack(side="left", padx=(8, 0))

        btn_batch_report = ttk.Button(
            toolbar,
            text="Export Batch Report",
            style="Secondary.TButton",
            command=self.on_export_batch_report_clicked,
        )
        btn_batch_report.pack(side="left", padx=(8, 0))
        self._action_buttons.append(btn_batch_report)

        btn_remove = ttk.Button(
            toolbar,
            text="Remove Selected Baseline",
            style="Danger.TButton",
            command=self.on_remove_selected_baseline,
        )
        btn_remove.pack(side="left", padx=(8, 0))
        self._action_buttons.append(btn_remove)

        btn_refresh = ttk.Button(
            toolbar,
            text="Refresh",
            style="Secondary.TButton",
            command=self.refresh_dashboard,
        )
        btn_refresh.pack(side="right")

        # Monitored Files Table
        monitored_card = self._make_card(self.tab_dashboard, padding=8)
        monitored_card.pack(fill="both", expand=True, pady=(0, 8))
        ttk.Label(
            monitored_card,
            text="Monitored Baseline Files (Stored Separately in data/baselines.json)",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 4))

        cols = ("file_name", "size", "baseline_hash", "created_at", "last_status", "file_path")
        self.tree_baselines = ttk.Treeview(
            monitored_card,
            columns=cols,
            show="headings",
            style="Cyber.Treeview",
            height=4,
        )
        headings = {
            "file_name": ("File Name", 170),
            "size": ("Size", 75),
            "baseline_hash": ("Baseline SHA-256 (Preview)", 200),
            "created_at": ("Baseline Saved", 160),
            "last_status": ("Latest Check Status", 240),
            "file_path": ("File Path", 260),
        }
        for col, (title, width) in headings.items():
            self.tree_baselines.heading(col, text=title)
            self.tree_baselines.column(col, width=width, anchor="w")

        scroll_b = ttk.Scrollbar(
            monitored_card, orient="vertical", command=self.tree_baselines.yview
        )
        self.tree_baselines.configure(yscrollcommand=scroll_b.set)
        self.tree_baselines.pack(side="left", fill="both", expand=True)
        scroll_b.pack(side="right", fill="y")
        self.tree_baselines.bind("<Double-1>", lambda _e: self.on_inspect_selected_baseline())

        # Recent Persistent Activities Table
        activity_card = self._make_card(self.tab_dashboard, padding=8)
        activity_card.pack(fill="both", expand=True)
        ttk.Label(
            activity_card,
            text="Recent Verification Activities (Saved in data/activity_history.csv)",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 4))

        act_cols = ("timestamp", "file_name", "status", "expectation", "summary")
        self.tree_recent = ttk.Treeview(
            activity_card,
            columns=act_cols,
            show="headings",
            style="Cyber.Treeview",
            height=4,
        )
        act_headings = {
            "timestamp": ("Time", 160),
            "file_name": ("File Name", 165),
            "status": ("Action / Result", 245),
            "expectation": ("Change Type", 175),
            "summary": ("Details", 340),
        }
        for col, (title, width) in act_headings.items():
            self.tree_recent.heading(col, text=title)
            self.tree_recent.column(col, width=width, anchor="w")

        scroll_r = ttk.Scrollbar(
            activity_card, orient="vertical", command=self.tree_recent.yview
        )
        self.tree_recent.configure(yscrollcommand=scroll_r.set)
        self.tree_recent.pack(side="left", fill="both", expand=True)
        scroll_r.pack(side="right", fill="y")

    def _build_monitor_tab(self) -> None:
        # Step 1: File Selection & Metadata
        file_card = self._make_card(self.tab_monitor, padding=9)
        file_card.pack(fill="x", pady=(0, 8))
        ttk.Label(
            file_card,
            text="1. File Selection & Metadata Inspection",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        pick_row = tk.Frame(file_card, bg=COLORS["surface"])
        pick_row.pack(fill="x", pady=(0, 6))

        entry_path = ttk.Entry(pick_row, textvariable=self.var_selected_path, font=("Consolas", 10))
        entry_path.pack(side="left", fill="x", expand=True, ipady=3)

        btn_browse = ttk.Button(
            pick_row,
            text="Browse File...",
            style="Accent.TButton",
            command=self.on_browse_file,
        )
        btn_browse.pack(side="left", padx=(8, 0))
        self._action_buttons.append(btn_browse)

        btn_load = ttk.Button(
            pick_row,
            text="Load Metadata",
            style="Secondary.TButton",
            command=lambda: self.load_file_metadata(self.var_selected_path.get()),
        )
        btn_load.pack(side="left", padx=(6, 0))
        self._action_buttons.append(btn_load)

        meta_grid = tk.Frame(file_card, bg=COLORS["surface"])
        meta_grid.pack(fill="x")
        meta_rows = (
            ("File Name:", self.var_meta_name, "File Size:", self.var_meta_size),
            ("Modified Time:", self.var_meta_modified, "Baseline Status:", self.var_meta_baseline),
        )
        for r_idx, (l1, v1, l2, v2) in enumerate(meta_rows):
            ttk.Label(meta_grid, text=l1, style="Muted.TLabel").grid(
                row=r_idx, column=0, sticky="w", padx=(0, 6), pady=1
            )
            ttk.Label(meta_grid, textvariable=v1, style="CardBody.TLabel").grid(
                row=r_idx, column=1, sticky="w", padx=(0, 24), pady=1
            )
            ttk.Label(meta_grid, text=l2, style="Muted.TLabel").grid(
                row=r_idx, column=2, sticky="w", padx=(0, 6), pady=1
            )
            ttk.Label(meta_grid, textvariable=v2, style="CardBody.TLabel").grid(
                row=r_idx, column=3, sticky="w", pady=1
            )
        ttk.Label(meta_grid, text="Full Path:", style="Muted.TLabel").grid(
            row=2, column=0, sticky="w", padx=(0, 6), pady=1
        )
        ttk.Label(meta_grid, textvariable=self.var_meta_path, style="CardBody.TLabel").grid(
            row=2, column=1, columnspan=3, sticky="w", pady=1
        )

        # Step 2 & 3 side-by-side: Baseline Actions & Integrity Verification
        action_split = ttk.Frame(self.tab_monitor, style="App.TFrame")
        action_split.pack(fill="x", pady=(0, 8))
        action_split.columnconfigure(0, weight=1)
        action_split.columnconfigure(1, weight=1)

        base_card = self._make_card(action_split, padding=9)
        base_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ttk.Label(
            base_card,
            text="2. Baseline Creation (SHA-256)",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))
        ttk.Label(
            base_card,
            text="Baseline Notes (optional, e.g. 'Initial approved lab file'):",
            style="Muted.TLabel",
        ).pack(anchor="w")
        ttk.Entry(base_card, textvariable=self.var_baseline_notes, font=("Segoe UI", 9)).pack(
            fill="x", pady=(3, 8), ipady=2
        )
        base_btns = tk.Frame(base_card, bg=COLORS["surface"])
        base_btns.pack(fill="x")
        btn_save_base = ttk.Button(
            base_btns,
            text="Generate & Save Baseline Hash",
            style="Accent.TButton",
            command=self.on_save_baseline_clicked,
        )
        btn_save_base.pack(side="left")
        self._action_buttons.append(btn_save_base)

        btn_preview_hash = ttk.Button(
            base_btns,
            text="Preview SHA-256 Only",
            style="Secondary.TButton",
            command=self.on_preview_hash_clicked,
        )
        btn_preview_hash.pack(side="left", padx=(8, 0))
        self._action_buttons.append(btn_preview_hash)

        ver_card = self._make_card(action_split, padding=9)
        ver_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        ttk.Label(
            ver_card,
            text="3. Verify Integrity & Document Any Change",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        doc_row = tk.Frame(ver_card, bg=COLORS["surface"])
        doc_row.pack(fill="x", pady=(0, 4))
        ttk.Label(doc_row, text="If changed:", style="Muted.TLabel").pack(side="left")
        combo = ttk.Combobox(
            doc_row,
            textvariable=self.var_expectation,
            values=list(config.CHANGE_EXPECTATION_OPTIONS),
            state="readonly",
            width=26,
        )
        combo.pack(side="left", padx=(8, 0))

        ttk.Label(
            ver_card,
            text="Explanation (explain whether any change was expected):",
            style="Muted.TLabel",
        ).pack(anchor="w")
        ttk.Entry(ver_card, textvariable=self.var_explanation, font=("Segoe UI", 9)).pack(
            fill="x", pady=(3, 8), ipady=2
        )
        btn_row = tk.Frame(ver_card, bg=COLORS["surface"])
        btn_row.pack(fill="x")
        btn_verify = ttk.Button(
            btn_row,
            text="Verify File Integrity",
            style="Accent.TButton",
            command=self.on_verify_file_clicked,
        )
        btn_verify.pack(side="left")
        self._action_buttons.append(btn_verify)

        ttk.Label(btn_row, text="Report:", style="Muted.TLabel").pack(
            side="left", padx=(14, 4)
        )
        ttk.Combobox(
            btn_row,
            textvariable=self.var_report_format,
            values=["HTML", "TXT"],
            state="readonly",
            width=6,
        ).pack(side="left")

        btn_export_report = ttk.Button(
            btn_row,
            text="Generate Report",
            style="Secondary.TButton",
            command=self.on_export_single_report_clicked,
        )
        btn_export_report.pack(side="left", padx=(6, 0))
        self._action_buttons.append(btn_export_report)

        # Result Display Card
        result_card = self._make_card(self.tab_monitor, padding=9)
        result_card.pack(fill="both", expand=True)
        ttk.Label(
            result_card,
            text="4. Integrity Comparison Result",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        self.lbl_result_banner = tk.Label(
            result_card,
            textvariable=self.var_result_banner,
            bg=COLORS["neutral_bg"],
            fg=COLORS["neutral_fg"],
            font=("Segoe UI", 11, "bold"),
            anchor="w",
            padx=10,
            pady=6,
        )
        self.lbl_result_banner.pack(fill="x", pady=(0, 6))

        hash_grid = tk.Frame(result_card, bg=COLORS["surface"])
        hash_grid.pack(fill="x", pady=(0, 6))
        hash_grid.columnconfigure(1, weight=1)

        ttk.Label(hash_grid, text="Original Baseline SHA-256:", style="Muted.TLabel").grid(
            row=0, column=0, sticky="w", padx=(0, 10), pady=2
        )
        tk.Entry(
            hash_grid,
            textvariable=self.var_original_hash,
            state="readonly",
            readonlybackground=COLORS["bg"],
            fg=COLORS["accent"],
            font=("Consolas", 10),
            relief="flat",
        ).grid(row=0, column=1, sticky="ew", ipady=3, pady=2)

        ttk.Label(hash_grid, text="Current File SHA-256:", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 10), pady=2
        )
        tk.Entry(
            hash_grid,
            textvariable=self.var_current_hash,
            state="readonly",
            readonlybackground=COLORS["bg"],
            fg=COLORS["text"],
            font=("Consolas", 10),
            relief="flat",
        ).grid(row=1, column=1, sticky="ew", ipady=3, pady=2)

        ttk.Label(
            result_card, textvariable=self.var_result_meta, style="Muted.TLabel"
        ).pack(anchor="w", pady=(0, 4))

        self.txt_conclusion = tk.Text(
            result_card,
            height=3,
            wrap="word",
            bg=COLORS["bg"],
            fg=COLORS["text"],
            font=("Segoe UI", 9),
            relief="flat",
            padx=8,
            pady=6,
        )
        self.txt_conclusion.pack(fill="both", expand=True)
        self._set_conclusion_text(
            "Verification details and security conclusions will appear here after running a check."
        )

    def _build_history_tab(self) -> None:
        filter_card = self._make_card(self.tab_history, padding=10)
        filter_card.pack(fill="x", pady=(0, 8))
        ttk.Label(
            filter_card,
            text="Verification & Baseline Activity Log (data/activity_history.csv)",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        controls = tk.Frame(filter_card, bg=COLORS["surface"])
        controls.pack(fill="x")

        ttk.Label(controls, text="Search:", style="Muted.TLabel").pack(side="left")
        ttk.Entry(
            controls, textvariable=self.var_history_search, width=32, font=("Segoe UI", 9)
        ).pack(side="left", padx=(6, 12), ipady=3)

        ttk.Label(controls, text="Event Filter:", style="Muted.TLabel").pack(side="left")
        ttk.Combobox(
            controls,
            textvariable=self.var_history_filter,
            values=[
                "ALL",
                "INTEGRITY VERIFIED",
                "FILE MODIFIED",
                "FILE MISSING",
                "BASELINE SAVED",
                "BASELINE REMOVED",
                "VERIFICATION ERROR",
            ],
            state="readonly",
            width=22,
        ).pack(side="left", padx=(6, 12))

        ttk.Button(
            controls,
            text="Apply Filter",
            style="Accent.TButton",
            command=self.refresh_history,
        ).pack(side="left")

        ttk.Button(
            controls,
            text="Clear Filter",
            style="Secondary.TButton",
            command=self.on_clear_history_filter,
        ).pack(side="left", padx=(8, 0))

        table_card = self._make_card(self.tab_history, padding=8)
        table_card.pack(fill="both", expand=True, pady=(0, 8))

        cols = ("timestamp", "event_type", "file_name", "expectation", "orig_hash", "curr_hash", "explanation")
        self.tree_history = ttk.Treeview(
            table_card,
            columns=cols,
            show="headings",
            style="Cyber.Treeview",
            height=8,
        )
        headings = {
            "timestamp": ("Timestamp", 165),
            "event_type": ("Event / Result", 165),
            "file_name": ("File Name", 155),
            "expectation": ("Change Type", 165),
            "orig_hash": ("Original SHA-256", 145),
            "curr_hash": ("Current SHA-256", 145),
            "explanation": ("Explanation", 220),
        }
        for col, (title, width) in headings.items():
            self.tree_history.heading(col, text=title)
            self.tree_history.column(col, width=width, anchor="w")

        scroll_h = ttk.Scrollbar(
            table_card, orient="vertical", command=self.tree_history.yview
        )
        self.tree_history.configure(yscrollcommand=scroll_h.set)
        self.tree_history.pack(side="left", fill="both", expand=True)
        scroll_h.pack(side="right", fill="y")
        self.tree_history.bind("<<TreeviewSelect>>", self.on_history_row_selected)

        detail_card = self._make_card(self.tab_history, padding=10)
        detail_card.pack(fill="x")
        ttk.Label(
            detail_card, text="Selected Activity Details", style="Section.TLabel"
        ).pack(anchor="w", pady=(0, 4))
        ttk.Label(
            detail_card, textvariable=self.var_hist_summary, style="CardBody.TLabel"
        ).pack(anchor="w", pady=(0, 4))

        grid = tk.Frame(detail_card, bg=COLORS["surface"])
        grid.pack(fill="x")
        grid.columnconfigure(1, weight=1)
        ttk.Label(grid, text="Original Hash:", style="Muted.TLabel").grid(
            row=0, column=0, sticky="w", padx=(0, 10), pady=2
        )
        tk.Entry(
            grid,
            textvariable=self.var_hist_orig_hash,
            state="readonly",
            readonlybackground=COLORS["bg"],
            fg=COLORS["accent"],
            font=("Consolas", 9),
            relief="flat",
        ).grid(row=0, column=1, sticky="ew", ipady=3, pady=2)

        ttk.Label(grid, text="Current Hash:", style="Muted.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 10), pady=2
        )
        tk.Entry(
            grid,
            textvariable=self.var_hist_curr_hash,
            state="readonly",
            readonlybackground=COLORS["bg"],
            fg=COLORS["text"],
            font=("Consolas", 9),
            relief="flat",
        ).grid(row=1, column=1, sticky="ew", ipady=3, pady=2)

    def _build_guide_tab(self) -> None:
        guide_card = self._make_card(self.tab_guide, padding=16)
        guide_card.pack(fill="both", expand=True)
        ttk.Label(
            guide_card,
            text="Cybersecurity Principles & Lab Demonstration Guide",
            style="Section.TLabel",
        ).pack(anchor="w", pady=(0, 10))

        sections = [
            (
                "1. Why SHA-256 (Not MD5 or SHA-1)?",
                "SHA-256 generates a fixed 256-bit (64 hexadecimal character) cryptographic digest. "
                "MD5 and SHA-1 suffer from practical collision vulnerabilities, whereas SHA-256 provides strong "
                "collision resistance and exhibits the avalanche effect: changing a single bit completely changes the hash.",
            ),
            (
                "2. Baseline Isolation & Protection",
                "Monitored lab files are checked strictly in read-only mode via Windows PowerShell Get-FileHash. "
                "Baseline records are saved separately in data/baselines.json. In real deployments, baselines must be "
                "protected with OS permissions or offline storage so attackers cannot alter the baseline alongside files.",
            ),
            (
                "3. Detection vs. Attribution",
                "Cryptographic hashes prove whether a file has changed since its baseline was captured. "
                "However, hashes alone do not prove who modified the file or why — OS audit logs and access controls "
                "are needed for attribution, and operators must document whether changes were expected or unexpected.",
            ),
            (
                "4. Practical Demonstration Workflow",
                "Demo 1 (Normal): Select a sample file -> Generate & Save Baseline -> Verify Integrity (hashes match).\n"
                "Demo 2 (Modified): Edit the sample file -> Verify Integrity -> Observe FILE MODIFIED status & record Expected/Unexpected note.\n"
                "Demo 3 (Missing): Move or rename a monitored file -> Verify Integrity -> Observe FILE MISSING warning.",
            ),
        ]
        for heading, body in sections:
            box = tk.Frame(
                guide_card,
                bg=COLORS["surface_alt"],
                highlightthickness=1,
                highlightbackground=COLORS["border"],
                padx=12,
                pady=10,
            )
            box.pack(fill="x", pady=(0, 10))
            tk.Label(
                box,
                text=heading,
                bg=COLORS["surface_alt"],
                fg=COLORS["accent"],
                font=("Segoe UI", 10, "bold"),
            ).pack(anchor="w")
            tk.Label(
                box,
                text=body,
                bg=COLORS["surface_alt"],
                fg=COLORS["text"],
                font=("Segoe UI", 9),
                justify="left",
                wraplength=1040,
            ).pack(anchor="w", pady=(4, 0))

    def _set_conclusion_text(self, text: str) -> None:
        self.txt_conclusion.configure(state="normal")
        self.txt_conclusion.delete("1.0", "end")
        self.txt_conclusion.insert("1.0", text)
        self.txt_conclusion.configure(state="disabled")

    def _set_banner_style(self, status_kind: str, text: str) -> None:
        palette = {
            "verified": (COLORS["success_bg"], COLORS["success_fg"]),
            "modified": (COLORS["warning_bg"], COLORS["warning_fg"]),
            "missing": (COLORS["danger_bg"], COLORS["danger_fg"]),
            "error": (COLORS["danger_bg"], COLORS["danger_fg"]),
            "neutral": (COLORS["neutral_bg"], COLORS["neutral_fg"]),
        }
        bg, fg = palette.get(status_kind, palette["neutral"])
        self.lbl_result_banner.configure(bg=bg, fg=fg)
        self.var_result_banner.set(text)

    def _set_busy(self, busy: bool, message: str = "") -> None:
        self._is_busy = busy
        state = "disabled" if busy else "normal"
        for btn in self._action_buttons:
            btn.configure(state=state)
        self.root.configure(cursor="watch" if busy else "")
        if message:
            self.var_status_bar.set(message)
        self.root.update_idletasks()

    def _run_background_task(
        self,
        busy_message: str,
        work_fn: Callable[[], T],
        on_success: Callable[[T], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        if self._is_busy:
            return
        self._set_busy(True, busy_message)

        if self.sync_mode:
            try:
                result = work_fn()
            except Exception as exc:
                self._set_busy(False)
                on_error(exc)
            else:
                self._set_busy(False)
                on_success(result)
            return

        def worker() -> None:
            try:
                result = work_fn()
            except Exception as exc:
                self._task_queue.put(("err", exc, on_error))
            else:
                self._task_queue.put(("ok", result, on_success))

        threading.Thread(target=worker, daemon=True).start()
        try:
            self.root.after(40, self._poll_task_queue)
        except tk.TclError:
            pass

    def _poll_task_queue(self) -> None:
        """Drain background task outcomes strictly on the Tkinter main UI thread."""
        handled_completion = False
        while True:
            try:
                kind, payload, callback = self._task_queue.get_nowait()
            except queue.Empty:
                break
            handled_completion = True
            if kind == "ok":
                self._finish_task_success(payload, callback)
            else:
                self._finish_task_error(payload, callback)

        if self._is_busy and not handled_completion:
            try:
                self.root.after(40, self._poll_task_queue)
            except tk.TclError:
                pass

    def _finish_task_success(self, result: T, callback: Callable[[T], None]) -> None:
        self._set_busy(False)
        callback(result)

    def _finish_task_error(self, exc: Exception, callback: Callable[[Exception], None]) -> None:
        self._set_busy(False)
        callback(exc)

    def refresh_dashboard(self) -> None:
        """Reload monitored baseline rows, persistent KPI totals, and recent activities."""
        try:
            records = self.store.list_baselines()
        except baseline_store.BaselineError as exc:
            messagebox.showerror("Baseline Load Error", str(exc), parent=self.root)
            return

        latest_statuses = self.history_logger.latest_verification_by_path()
        recent_records = self.history_logger.list_history(limit=30)
        metrics = self.history_logger.get_metrics()

        for item_id in self.tree_baselines.get_children():
            self.tree_baselines.delete(item_id)

        for rec in records:
            key = baseline_store.normalize_path_key(rec.file_path)
            last_status = latest_statuses.get(key, "Baseline Recorded (Pending Check)")
            hash_preview = f"{rec.sha256_hash[:16]}...{rec.sha256_hash[-8:]}"
            self.tree_baselines.insert(
                "",
                "end",
                values=(
                    rec.file_name,
                    rec.file_size_display,
                    hash_preview,
                    rec.baseline_created_at,
                    last_status,
                    rec.file_path,
                ),
            )

        for item_id in self.tree_recent.get_children():
            self.tree_recent.delete(item_id)
        for act in recent_records:
            self.tree_recent.insert(
                "",
                "end",
                values=(
                    act.timestamp,
                    act.file_name,
                    act.status,
                    act.change_expectation,
                    act.explanation,
                ),
            )

        self.var_kpi_monitored.set(str(len(records)))
        self.var_kpi_verified.set(str(metrics.successful_checks))
        self.var_kpi_modified.set(str(metrics.modified_checks))
        self.var_kpi_failures.set(str(metrics.verification_failures))
        self.refresh_history()

    def refresh_history(self) -> None:
        """Populate the Activity History tab using current search and event filters."""
        records = self.history_logger.list_history(
            search_query=self.var_history_search.get(),
            event_filter=self.var_history_filter.get(),
        )
        self._displayed_history_records = records

        for item_id in self.tree_history.get_children():
            self.tree_history.delete(item_id)

        self.var_hist_orig_hash.set("-")
        self.var_hist_curr_hash.set("-")
        self.var_hist_summary.set(
            "Select any row above to inspect its full SHA-256 hashes and explanation."
            if records
            else "No matching activity records found."
        )

        for idx, rec in enumerate(records):
            orig_prev = (
                f"{rec.original_hash[:12]}...{rec.original_hash[-6:]}"
                if len(rec.original_hash) == 64
                else rec.original_hash
            )
            curr_prev = (
                f"{rec.current_hash[:12]}...{rec.current_hash[-6:]}"
                if len(rec.current_hash) == 64
                else rec.current_hash
            )
            self.tree_history.insert(
                "",
                "end",
                iid=str(idx),
                values=(
                    rec.timestamp,
                    rec.event_type,
                    rec.file_name,
                    rec.change_expectation,
                    orig_prev,
                    curr_prev,
                    rec.explanation,
                ),
            )

    def on_clear_history_filter(self) -> None:
        self.var_history_search.set("")
        self.var_history_filter.set("ALL")
        self.refresh_history()

    def on_history_row_selected(self, _event: object = None) -> None:
        selected = self.tree_history.selection()
        if not selected:
            return
        idx = int(selected[0])
        if 0 <= idx < len(self._displayed_history_records):
            rec = self._displayed_history_records[idx]
            self.var_hist_orig_hash.set(rec.original_hash)
            self.var_hist_curr_hash.set(rec.current_hash)
            self.var_hist_summary.set(
                f"{rec.timestamp}  |  {rec.file_name}  |  {rec.status}  "
                f"({rec.change_expectation}) — {rec.explanation}"
            )

    def on_browse_file(self) -> None:
        initial_dir = (
            config.SAMPLE_FILES_DIR
            if config.SAMPLE_FILES_DIR.is_dir()
            else config.PROJECT_ROOT
        )
        chosen = filedialog.askopenfilename(
            parent=self.root,
            title="Select a File for SHA-256 Integrity Monitoring",
            initialdir=str(initial_dir),
            filetypes=[
                ("All Files", "*.*"),
                ("Text & Config Files", "*.txt *.ini *.json *.csv *.md *.log"),
                ("Scripts & Code", "*.py *.ps1 *.bat"),
            ],
        )
        if chosen:
            self.var_selected_path.set(chosen)
            self.load_file_metadata(chosen)

    def load_file_metadata(self, raw_path: str) -> bool:
        """Inspect file metadata and baseline status cleanly without modifying the file."""
        cleaned = raw_path.strip()
        if not cleaned:
            messagebox.showwarning(
                "No File Selected", "Please select or enter a valid file path.", parent=self.root
            )
            return False

        target = Path(cleaned)
        self._selected_path = target
        self.var_selected_path.set(str(target))
        try:
            baseline = self.store.get_baseline(target)
        except baseline_store.BaselineError as exc:
            self._handle_hash_error(exc)
            return False

        try:
            meta = hasher.get_file_metadata(target)
        except hasher.MonitoredFileNotFoundError:
            self.var_meta_name.set(target.name or "-")
            self.var_meta_path.set(str(target))
            self.var_meta_size.set("N/A")
            self.var_meta_modified.set("N/A")
            if baseline is not None:
                self.var_meta_baseline.set("Monitored (FILE MISSING ON DISK)")
                self.var_original_hash.set(baseline.sha256_hash)
                self._set_banner_style("missing", config.STATUS_MISSING)
            else:
                self.var_meta_baseline.set("File Not Found")
                self.var_original_hash.set("-")
                self._set_banner_style("error", "Selected file does not exist.")
            self.var_current_hash.set("-")
            return False
        except hasher.HashingError as exc:
            self.var_meta_name.set(target.name or "-")
            self.var_meta_path.set(str(target))
            self.var_meta_size.set("N/A")
            self.var_meta_modified.set("N/A")
            self.var_meta_baseline.set("Unreadable / Invalid Target")
            messagebox.showerror("File Inspection Error", str(exc), parent=self.root)
            return False

        self.var_meta_name.set(meta.file_name)
        self.var_meta_path.set(meta.file_path)
        self.var_meta_size.set(f"{meta.file_size_display} ({meta.file_size_bytes} bytes)")
        self.var_meta_modified.set(meta.modified_timestamp)

        if baseline is not None:
            self.var_meta_baseline.set(f"Monitored (Saved {baseline.baseline_created_at})")
            self.var_original_hash.set(baseline.sha256_hash)
        else:
            self.var_meta_baseline.set("Not Monitored Yet")
            self.var_original_hash.set("-")

        self.var_current_hash.set("-")
        self.var_result_meta.set("Timestamp: -   |   Expectation: -")
        self._set_banner_style(
            "neutral", "File loaded. Save a baseline hash or verify integrity."
        )
        self._set_conclusion_text("Ready to compute SHA-256 hash using Windows PowerShell Get-FileHash.")
        self.var_status_bar.set(f"Loaded metadata for {meta.file_name}")
        return True

    def on_preview_hash_clicked(self) -> None:
        raw_path = self.var_selected_path.get().strip()
        if not raw_path:
            messagebox.showwarning("No File Selected", "Select a file first.", parent=self.root)
            return

        self._run_background_task(
            f"Computing SHA-256 preview via {config.PRIMARY_HASHING_UTILITY}...",
            lambda: hasher.compute_sha256(raw_path),
            self._handle_preview_success,
            self._handle_hash_error,
        )

    def _handle_preview_success(self, result: hasher.HashResult) -> None:
        self.load_file_metadata(result.metadata.file_path)
        self.var_current_hash.set(result.sha256_hash)
        self._set_banner_style("neutral", "SHA-256 Preview Computed (Baseline Not Saved)")
        self.var_result_meta.set(
            f"Computed At: {result.hashed_at}   |   Utility: {result.utility}"
        )
        self._set_conclusion_text(
            f"Read-only SHA-256 digest computed for '{result.metadata.file_name}'. "
            "Click 'Generate & Save Baseline Hash' to store this digest as the trusted baseline."
        )
        self.var_status_bar.set(f"Previewed SHA-256 hash for {result.metadata.file_name}")

    def on_save_baseline_clicked(self) -> None:
        raw_path = self.var_selected_path.get().strip()
        if not raw_path:
            messagebox.showwarning("No File Selected", "Select a file first.", parent=self.root)
            return

        try:
            existing = self.store.get_baseline(raw_path)
        except baseline_store.BaselineError as exc:
            self._handle_hash_error(exc)
            return

        overwrite = False
        if existing is not None:
            confirm = messagebox.askyesno(
                "Confirm Baseline Overwrite",
                f"A baseline already exists for '{existing.file_name}' "
                f"(saved {existing.baseline_created_at}).\n\n"
                "Do you want to overwrite the existing baseline with a new SHA-256 hash?",
                parent=self.root,
            )
            if not confirm:
                self.var_status_bar.set("Baseline overwrite cancelled by user.")
                return
            overwrite = True

        notes = self.var_baseline_notes.get().strip()
        self._run_background_task(
            f"Generating SHA-256 baseline via {config.PRIMARY_HASHING_UTILITY}...",
            lambda: self.store.create_baseline_for_file(
                raw_path, notes=notes, overwrite=overwrite
            ),
            self._handle_baseline_saved,
            self._handle_hash_error,
        )

    def _handle_baseline_saved(self, record: baseline_store.BaselineRecord) -> None:
        self.load_file_metadata(record.file_path)
        self.var_original_hash.set(record.sha256_hash)
        self.var_current_hash.set(record.sha256_hash)
        self._set_banner_style("verified", "BASELINE SAVED: Original SHA-256 hash recorded.")
        self.var_result_meta.set(
            f"Saved At: {record.baseline_created_at}   |   Store: data/baselines.json"
        )
        self._set_conclusion_text(
            f"Saved trusted SHA-256 baseline for '{record.file_name}' in isolated storage. "
            "Remember to protect baselines against unauthorized modification."
        )
        self.history_logger.log_baseline_event(
            record,
            event_type="BASELINE SAVED",
            explanation=record.notes or "Original SHA-256 baseline stored",
        )
        self.refresh_dashboard()
        self.var_status_bar.set(f"Baseline saved for {record.file_name}")

    def on_verify_file_clicked(self) -> None:
        raw_path = self.var_selected_path.get().strip()
        if not raw_path:
            messagebox.showwarning("No File Selected", "Select a file first.", parent=self.root)
            return

        try:
            baseline = self.store.get_baseline(raw_path)
        except baseline_store.BaselineError as exc:
            self._handle_hash_error(exc)
            return

        if baseline is None:
            messagebox.showwarning(
                "No Baseline Recorded",
                "No baseline hash exists for this file yet.\n"
                "Click 'Generate & Save Baseline Hash' first before verifying integrity.",
                parent=self.root,
            )
            return

        expectation = self.var_expectation.get()
        explanation = self.var_explanation.get().strip()

        self._run_background_task(
            f"Verifying SHA-256 integrity via {config.PRIMARY_HASHING_UTILITY}...",
            lambda: self.verifier.verify_file(
                raw_path, change_expectation=expectation, explanation=explanation
            ),
            self._handle_verify_success,
            self._handle_hash_error,
        )

    def _handle_verify_success(self, result: verifier.VerificationResult) -> None:
        self._last_verification_result = result
        self.history_logger.log_verification(result)
        self.var_original_hash.set(result.original_hash)
        self.var_current_hash.set(result.current_hash)
        self.var_result_meta.set(
            f"Verified At: {result.verified_at}   |   Change Type: {result.change_expectation}"
        )

        if result.is_verified:
            kind = "verified"
            self.var_meta_baseline.set(f"Monitored (Verified {result.verified_at})")
        elif result.is_modified:
            kind = "modified"
            self.var_meta_baseline.set(f"Monitored (MODIFIED {result.verified_at})")
        elif result.is_missing:
            kind = "missing"
            self.var_meta_baseline.set("Monitored (FILE MISSING)")
            self.var_meta_size.set("N/A")
            self.var_meta_modified.set("N/A")
        else:
            kind = "error"
            self.var_meta_baseline.set("Monitored (READ ERROR)")

        self._set_banner_style(kind, result.status)
        self._set_conclusion_text(
            f"{result.conclusion}\n\nExplanation: {result.explanation}"
        )
        self.refresh_dashboard()
        self.var_status_bar.set(f"Verification complete: {result.file_name} -> {result.status}")

    def export_current_report(self, format_type: str | None = None) -> Path | None:
        """Generate a verification report for the latest single-file check."""
        if self._last_verification_result is None:
            messagebox.showwarning(
                "No Verification Result",
                "Run 'Verify File Integrity' on a file before generating a report.",
                parent=self.root,
            )
            return None
        fmt = (format_type or self.var_report_format.get()).strip().lower()
        return report_generator.generate_single_report(
            self._last_verification_result,
            output_dir=self.reports_dir,
            format_type=fmt,
        )

    def on_export_single_report_clicked(self) -> None:
        report_path = self.export_current_report()
        if report_path is None:
            return
        self.var_status_bar.set(f"Saved verification report: {report_path.name}")
        messagebox.showinfo(
            "Verification Report Saved",
            f"Report saved successfully to:\n{report_path}",
            parent=self.root,
        )

    def export_batch_report(self, format_type: str = "html") -> Path | None:
        """Generate a combined report from the latest batch check."""
        if not self._last_batch_results:
            messagebox.showwarning(
                "No Batch Check Available",
                "Run 'Verify All Monitored Files' first to create a batch report.",
                parent=self.root,
            )
            return None
        return report_generator.generate_batch_report(
            self._last_batch_results,
            output_dir=self.reports_dir,
            format_type=format_type,
        )

    def on_export_batch_report_clicked(self) -> None:
        fmt = self.var_report_format.get().strip().lower()
        report_path = self.export_batch_report(format_type=fmt)
        if report_path is None:
            return
        self.var_status_bar.set(f"Saved batch report: {report_path.name}")
        messagebox.showinfo(
            "Batch Report Saved",
            f"Batch verification report saved to:\n{report_path}",
            parent=self.root,
        )

    def on_verify_all_clicked(self) -> None:
        if self.store.count() == 0:
            messagebox.showinfo(
                "No Monitored Files",
                "No baseline records exist yet. Select a file and generate a baseline first.",
                parent=self.root,
            )
            return

        self._run_background_task(
            f"Running batch SHA-256 verification on {self.store.count()} file(s)...",
            self.verifier.verify_all,
            self._handle_verify_all_success,
            self._handle_hash_error,
        )

    def _handle_verify_all_success(self, results: list[verifier.VerificationResult]) -> None:
        self._last_batch_results = list(results)
        for res in results:
            self.history_logger.log_verification(res)
        self.refresh_dashboard()

        ok_cnt = sum(1 for r in results if r.is_verified)
        mod_cnt = sum(1 for r in results if r.is_modified)
        miss_cnt = sum(1 for r in results if r.is_missing)
        err_cnt = sum(1 for r in results if r.is_error)

        summary = (
            f"Batch check finished across {len(results)} monitored file(s):\n"
            f"• Integrity Verified: {ok_cnt}\n"
            f"• File Modified: {mod_cnt}\n"
            f"• File Missing: {miss_cnt}\n"
            f"• Read/Verification Errors: {err_cnt}"
        )
        self.var_status_bar.set(
            f"Batch check complete: {ok_cnt} verified, {mod_cnt} modified, {miss_cnt} missing."
        )
        messagebox.showinfo("Batch Verification Complete", summary, parent=self.root)

    def on_inspect_selected_baseline(self) -> None:
        selected = self.tree_baselines.selection()
        if not selected:
            messagebox.showinfo(
                "No Row Selected",
                "Select a monitored file from the table first.",
                parent=self.root,
            )
            return
        values = self.tree_baselines.item(selected[0], "values")
        file_path = values[5]
        self.notebook.select(self.tab_monitor)
        self.var_selected_path.set(file_path)
        self.load_file_metadata(file_path)

    def on_remove_selected_baseline(self) -> None:
        selected = self.tree_baselines.selection()
        if not selected:
            messagebox.showinfo(
                "No Row Selected",
                "Select a monitored baseline row to remove.",
                parent=self.root,
            )
            return
        values = self.tree_baselines.item(selected[0], "values")
        file_name = values[0]
        file_path = values[5]

        confirm = messagebox.askyesno(
            "Confirm Baseline Removal",
            f"Remove '{file_name}' from baseline monitoring?\n\n"
            "Note: This only removes the baseline record; the file itself will NOT be deleted.",
            parent=self.root,
        )
        if not confirm:
            return

        existing_record = self.store.get_baseline(file_path)
        if self.store.remove_baseline(file_path):
            if existing_record is not None:
                self.history_logger.log_baseline_event(
                    existing_record,
                    event_type="BASELINE REMOVED",
                    explanation="Monitoring removed by user (original file untouched)",
                )
            self.refresh_dashboard()
            self.var_status_bar.set(f"Removed baseline entry for {file_name}")

    def _handle_hash_error(self, exc: Exception) -> None:
        self.var_status_bar.set(f"Error: {exc}")
        messagebox.showerror("Operation Failed", str(exc), parent=self.root)

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    app = FileIntegrityApp()
    app.run()


if __name__ == "__main__":
    main()
