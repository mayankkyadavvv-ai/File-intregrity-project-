"""Stage 7 verification tests: persistent CSV activity history and report export."""

import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest import mock

from src import (
    baseline_store,
    config,
    gui,
    history_logger,
    report_generator,
    verifier,
)


class TestStage7HistoryAndReports(unittest.TestCase):
    """Verify CSV activity history persistence, filtering, and TXT/HTML reporting."""

    def setUp(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self._temp_dir.name)
        self.lab_dir = self.root / "lab_files"
        self.data_dir = self.root / "data"
        self.reports_dir = self.root / "reports"
        self.lab_dir.mkdir(parents=True, exist_ok=True)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self.store = baseline_store.BaselineStore(self.data_dir / "baselines.json")
        self.engine = verifier.IntegrityVerifier(self.store)
        self.logger = history_logger.HistoryLogger(self.data_dir / "activity_history.csv")

    def tearDown(self) -> None:
        self._temp_dir.cleanup()

    def test_history_logger_persistence_filtering_and_metrics(self) -> None:
        f_ok = self.lab_dir / "policy.txt"
        f_mod = self.lab_dir / "settings.ini"
        f_ok.write_text("Policy v1", encoding="utf-8")
        f_mod.write_text("port=8080", encoding="utf-8")

        rec_ok = self.store.create_baseline_for_file(f_ok, notes="Approved policy")
        rec_mod = self.store.create_baseline_for_file(f_mod, notes="Approved config")
        self.logger.log_baseline_event(rec_ok, "BASELINE SAVED")
        self.logger.log_baseline_event(rec_mod, "BASELINE SAVED")

        res_ok = self.engine.verify_file(f_ok)
        self.logger.log_verification(res_ok)

        f_mod.write_text("port=9999", encoding="utf-8")
        res_mod = self.engine.verify_file(
            f_mod,
            change_expectation=config.CHANGE_EXPECTATION_UNEXPECTED,
            explanation="Unexpected port modification",
        )
        self.logger.log_verification(res_mod)

        # Reload with a brand new HistoryLogger instance to confirm CSV persistence
        reloaded = history_logger.HistoryLogger(self.data_dir / "activity_history.csv")
        all_rows = reloaded.list_history()
        self.assertEqual(len(all_rows), 4)
        self.assertEqual(all_rows[0].file_name, "settings.ini")
        self.assertEqual(all_rows[0].event_type, "FILE MODIFIED")

        # Filtering by event type & text search
        only_mod = reloaded.list_history(event_filter="FILE MODIFIED")
        self.assertEqual(len(only_mod), 1)
        self.assertEqual(only_mod[0].change_expectation, config.CHANGE_EXPECTATION_UNEXPECTED)

        only_policy = reloaded.list_history(search_query="policy")
        self.assertEqual(len(only_policy), 2)

        metrics = reloaded.get_metrics()
        self.assertEqual(metrics.total_events, 4)
        self.assertEqual(metrics.total_checks, 2)
        self.assertEqual(metrics.successful_checks, 1)
        self.assertEqual(metrics.modified_checks, 1)
        self.assertEqual(metrics.verification_failures, 1)

    def test_single_report_generation_txt_and_html_with_escaping(self) -> None:
        sample = self.lab_dir / "audit_sample.txt"
        sample.write_text("line 1", encoding="utf-8")
        self.store.create_baseline_for_file(sample)

        sample.write_text("line 1 edited", encoding="utf-8")
        res = self.engine.verify_file(
            sample,
            change_expectation=config.CHANGE_EXPECTATION_EXPECTED,
            explanation="Authorized update <script>test</script> & signoff",
        )

        txt_path = report_generator.generate_single_report(
            res, output_dir=self.reports_dir, format_type="txt"
        )
        html_path = report_generator.generate_single_report(
            res, output_dir=self.reports_dir, format_type="html"
        )

        self.assertTrue(txt_path.is_file())
        self.assertTrue(html_path.is_file())

        txt_body = txt_path.read_text(encoding="utf-8")
        for expected_fragment in (
            config.PROJECT_TITLE,
            "audit_sample.txt",
            res.original_hash,
            res.current_hash,
            config.STATUS_MODIFIED,
            res.verified_at,
            config.CHANGE_EXPECTATION_EXPECTED,
            "CONCLUSION",
            res.conclusion,
        ):
            self.assertIn(expected_fragment, txt_body)

        html_body = html_path.read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;test&lt;/script&gt; &amp; signoff", html_body)
        self.assertNotIn("<script>test</script>", html_body)
        self.assertIn(res.original_hash, html_body)
        self.assertIn(res.current_hash, html_body)

    def test_batch_report_generation_and_invalid_format_rejected(self) -> None:
        f1 = self.lab_dir / "a.txt"
        f2 = self.lab_dir / "b.txt"
        f1.write_text("one", encoding="utf-8")
        f2.write_text("two", encoding="utf-8")
        self.store.create_baseline_for_file(f1)
        self.store.create_baseline_for_file(f2)
        f2.unlink()

        results = self.engine.verify_all()
        txt_batch = report_generator.generate_batch_report(
            results, output_dir=self.reports_dir, format_type="txt"
        )
        html_batch = report_generator.generate_batch_report(
            results, output_dir=self.reports_dir, format_type="html"
        )
        self.assertTrue(txt_batch.is_file())
        self.assertTrue(html_batch.is_file())
        self.assertIn("a.txt", html_batch.read_text(encoding="utf-8"))
        self.assertIn("FILE MISSING", html_batch.read_text(encoding="utf-8"))

        with self.assertRaises(ValueError):
            report_generator.generate_single_report(
                results[0], output_dir=self.reports_dir, format_type="exe"
            )

    def test_gui_persists_history_across_restart_and_exports_reports(self) -> None:
        sample = self.lab_dir / "gui_persist.txt"
        sample.write_text("Persistent demo file", encoding="utf-8")

        tk_root1 = tk.Tk()
        tk_root1.withdraw()
        try:
            app1 = gui.FileIntegrityApp(
                root=tk_root1,
                store=self.store,
                history_store=self.logger,
                reports_dir=self.reports_dir,
                sync_mode=True,
            )
            app1.var_selected_path.set(str(sample))
            app1.on_save_baseline_clicked()
            app1.on_verify_file_clicked()

            # Export single report via GUI helper
            single_report = app1.export_current_report(format_type="html")
            self.assertIsNotNone(single_report)
            self.assertTrue(single_report.is_file())

            # Run batch check and export batch report via GUI
            with mock.patch("src.gui.messagebox.showinfo"):
                app1.on_verify_all_clicked()
            batch_report = app1.export_batch_report(format_type="txt")
            self.assertIsNotNone(batch_report)
            self.assertTrue(batch_report.is_file())
        finally:
            tk_root1.destroy()

        # Simulate reopening the application later with a fresh root window
        tk_root2 = tk.Tk()
        tk_root2.withdraw()
        try:
            app2 = gui.FileIntegrityApp(
                root=tk_root2,
                store=baseline_store.BaselineStore(self.data_dir / "baselines.json"),
                history_store=history_logger.HistoryLogger(
                    self.data_dir / "activity_history.csv"
                ),
                reports_dir=self.reports_dir,
                sync_mode=True,
            )
            self.assertEqual(app2.var_kpi_monitored.get(), "1")
            self.assertEqual(app2.var_kpi_verified.get(), "2")
            self.assertEqual(len(app2.tree_history.get_children()), 3)

            # Selecting row 0 populates full hashes in History detail fields
            app2.tree_history.selection_set("0")
            app2.on_history_row_selected()
            self.assertEqual(len(app2.var_hist_orig_hash.get()), 64)
            self.assertEqual(len(app2.var_hist_curr_hash.get()), 64)
        finally:
            tk_root2.destroy()


if __name__ == "__main__":
    unittest.main()
