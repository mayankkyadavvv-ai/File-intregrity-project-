"""Stage 6 verification tests: Tkinter dashboard, file metadata, and verification flows."""

import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from src import baseline_store, config, gui, history_logger


class TestStage6Gui(unittest.TestCase):
    """Verify GUI widgets, KPI updates, and end-to-end user actions without modals blocking."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root_dir = Path(self._temp_dir.name)
        self.lab_dir = self.root_dir / "lab"
        self.data_dir = self.root_dir / "data"
        self.reports_dir = self.root_dir / "reports"
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self.tk_root = tk.Tk()
        self.tk_root.withdraw()

        self.store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        self.hist = history_logger.HistoryLogger(self.data_dir / "activity_history.csv")
        self.app = gui.FileIntegrityApp(
            root=self.tk_root,
            store=self.store,
            history_store=self.hist,
            reports_dir=self.reports_dir,
            sync_mode=True,
        )
        self.tk_root.update_idletasks()

    def tearDown(self) -> None:
        try:
            self.tk_root.destroy()
        except tk.TclError:
            pass
        self._temp_dir.cleanup()

    def test_initial_dashboard_state_and_tabs(self) -> None:
        self.assertEqual(self.app.notebook.index("end"), 4)
        self.assertEqual(self.app.var_kpi_monitored.get(), "0")
        self.assertEqual(self.app.var_kpi_verified.get(), "0")
        self.assertEqual(self.app.var_kpi_modified.get(), "0")
        self.assertEqual(self.app.var_kpi_failures.get(), "0")
        self.assertEqual(len(self.app.tree_baselines.get_children()), 0)

    def test_preview_hash_does_not_create_baseline(self) -> None:
        sample = self.lab_dir / "preview_only.txt"
        sample.write_text("Preview SHA-256 content", encoding="utf-8")

        self.app.var_selected_path.set(str(sample))
        self.app.on_preview_hash_clicked()

        self.assertEqual(len(self.app.var_current_hash.get()), 64)
        self.assertEqual(self.app.var_original_hash.get(), "-")
        self.assertEqual(self.store.count(), 0)

    def test_save_verify_modify_and_missing_flow_updates_dashboard(self) -> None:
        sample = self.lab_dir / "demo_file.txt"
        sample.write_text("Initial trusted content", encoding="utf-8")

        # 1. Load & Save Baseline
        self.app.var_selected_path.set(str(sample))
        self.app.var_baseline_notes.set("Lab baseline")
        self.app.on_save_baseline_clicked()

        self.assertEqual(self.store.count(), 1)
        self.assertEqual(self.app.var_kpi_monitored.get(), "1")
        self.assertEqual(len(self.app.tree_baselines.get_children()), 1)
        original_hash = self.app.var_original_hash.get()
        self.assertEqual(len(original_hash), 64)

        # 2. Verify unchanged -> INTEGRITY VERIFIED
        self.app.on_verify_file_clicked()
        self.assertEqual(self.app.var_result_banner.get(), config.STATUS_VERIFIED)
        self.assertEqual(self.app.var_kpi_verified.get(), "1")
        self.assertEqual(self.app.var_kpi_failures.get(), "0")

        # 3. Modify file & verify with Expected Change note
        sample.write_text("Modified content for lab test", encoding="utf-8")
        self.app.var_expectation.set(config.CHANGE_EXPECTATION_EXPECTED)
        self.app.var_explanation.set("Scheduled lab edit")
        self.app.on_verify_file_clicked()

        self.assertEqual(self.app.var_result_banner.get(), config.STATUS_MODIFIED)
        self.assertNotEqual(self.app.var_current_hash.get(), original_hash)
        self.assertEqual(self.app.var_kpi_modified.get(), "1")
        self.assertEqual(self.app.var_kpi_failures.get(), "1")
        self.assertGreaterEqual(len(self.app.tree_recent.get_children()), 3)

        # 4. Move/delete file & verify -> FILE MISSING
        sample.unlink()
        self.app.on_verify_file_clicked()
        self.assertEqual(self.app.var_result_banner.get(), config.STATUS_MISSING)
        self.assertEqual(self.app.var_kpi_failures.get(), "2")

    def test_overwrite_confirmation_cancel_preserves_baseline(self) -> None:
        sample = self.lab_dir / "protected.txt"
        sample.write_text("Original version", encoding="utf-8")

        self.app.var_selected_path.set(str(sample))
        self.app.on_save_baseline_clicked()
        original_hash = self.store.get_baseline(sample).sha256_hash

        sample.write_text("Altered version", encoding="utf-8")
        with mock.patch("src.gui.messagebox.askyesno", return_value=False):
            self.app.on_save_baseline_clicked()

        still_original = self.store.get_baseline(sample).sha256_hash
        self.assertEqual(still_original, original_hash)


if __name__ == "__main__":
    unittest.main()
