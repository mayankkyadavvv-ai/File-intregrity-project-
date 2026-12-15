"""Stage 8 regression tests: report collision protection and corrupted store GUI guards."""

import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from src import baseline_store, config, gui, history_logger, report_generator, verifier


class TestStage8EdgeCases(unittest.TestCase):
    """Verify edge-case bug fixes discovered during Stage 8 practical auditing."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self._temp_dir.name)
        self.lab_dir = self.root / "lab"
        self.data_dir = self.root / "data"
        self.reports_dir = self.root / "reports"
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._temp_dir.cleanup()

    def test_rapid_reports_never_overwrite_earlier_reports(self) -> None:
        sample = self.lab_dir / "rapid.txt"
        sample.write_text("rapid check", encoding="utf-8")
        store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        store.create_baseline_for_file(sample)
        engine = verifier.IntegrityVerifier(store)
        res = engine.verify_file(sample)

        p1 = report_generator.generate_single_report(
            res, output_dir=self.reports_dir, format_type="txt"
        )
        p2 = report_generator.generate_single_report(
            res, output_dir=self.reports_dir, format_type="txt"
        )
        self.assertNotEqual(p1, p2)
        self.assertTrue(p1.is_file())
        self.assertTrue(p2.is_file())

    def test_gui_handles_corrupted_baseline_json_gracefully(self) -> None:
        bad_json = self.data_dir / "baselines.json"
        bad_json.write_text("{corrupt", encoding="utf-8")
        sample = self.lab_dir / "test.txt"
        sample.write_text("ok", encoding="utf-8")

        tk_root = tk.Tk()
        tk_root.withdraw()
        try:
            with mock.patch("src.gui.messagebox.showerror") as mock_err:
                app = gui.FileIntegrityApp(
                    root=tk_root,
                    store=baseline_store.BaselineStore(bad_json),
                    history_store=history_logger.HistoryLogger(
                        self.data_dir / "activity_history.csv"
                    ),
                    reports_dir=self.reports_dir,
                    sync_mode=True,
                )
                self.assertFalse(app.load_file_metadata(str(sample)))
                app.var_selected_path.set(str(sample))
                app.on_save_baseline_clicked()
                app.on_verify_file_clicked()
                self.assertGreaterEqual(mock_err.call_count, 3)
        finally:
            tk_root.destroy()

    def test_history_filter_empty_resets_detail_panel(self) -> None:
        sample = self.lab_dir / "filter_demo.txt"
        sample.write_text("hello", encoding="utf-8")
        store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        logger = history_logger.HistoryLogger(self.data_dir / "activity_history.csv")

        tk_root = tk.Tk()
        tk_root.withdraw()
        try:
            app = gui.FileIntegrityApp(
                root=tk_root,
                store=store,
                history_store=logger,
                reports_dir=self.reports_dir,
                sync_mode=True,
            )
            app.var_selected_path.set(str(sample))
            app.on_save_baseline_clicked()
            app.tree_history.selection_set("0")
            app.on_history_row_selected()
            self.assertEqual(len(app.var_hist_orig_hash.get()), 64)

            app.var_history_search.set("non_existent_query_xyz")
            app.refresh_history()
            self.assertEqual(app.var_hist_orig_hash.get(), "-")
            self.assertEqual(app.var_hist_curr_hash.get(), "-")
            self.assertIn("No matching", app.var_hist_summary.get())
        finally:
            tk_root.destroy()

    def test_async_threaded_background_execution(self) -> None:
        sample = self.lab_dir / "async_demo.txt"
        sample.write_text("Thread-safe async check", encoding="utf-8")
        store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        logger = history_logger.HistoryLogger(self.data_dir / "activity_history.csv")

        tk_root = tk.Tk()
        tk_root.withdraw()
        try:
            app = gui.FileIntegrityApp(
                root=tk_root,
                store=store,
                history_store=logger,
                reports_dir=self.reports_dir,
                sync_mode=False,
            )

            def pump_until_idle(timeout_s: float = 10.0) -> None:
                deadline = time.time() + timeout_s
                while app._is_busy and time.time() < deadline:
                    tk_root.update()
                    time.sleep(0.03)
                tk_root.update()
                self.assertFalse(app._is_busy, "Background GUI task timed out.")

            app.var_selected_path.set(str(sample))
            app.on_save_baseline_clicked()
            pump_until_idle()
            self.assertEqual(store.count(), 1)

            app.on_verify_file_clicked()
            pump_until_idle()
            self.assertEqual(app.var_result_banner.get(), config.STATUS_VERIFIED)
        finally:
            tk_root.destroy()


if __name__ == "__main__":
    unittest.main()
