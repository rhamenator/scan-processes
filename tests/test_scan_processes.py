import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import scan_processes


class ScanProcessesTests(unittest.TestCase):
    def test_normalize_whitelist_trims_lowercases_and_deduplicates(self):
        self.assertEqual(
            {"alpha.exe", "beta"},
            scan_processes.normalize_whitelist([" Alpha.EXE ", "beta", "alpha.exe", ""]),
        )

    def test_io_rate_detects_threshold_crossing(self):
        exceeded, rate = scan_processes.check_io_rate(3 * 1024 * 1024, 0, 2.0, 1.0)
        self.assertTrue(exceeded)
        self.assertAlmostEqual(3.0, rate)

    def test_io_rate_rejects_counter_reset_and_invalid_interval(self):
        self.assertEqual((False, 0.0), scan_processes.check_io_rate(1, 2, 0, 1))
        self.assertEqual((False, 0.0), scan_processes.check_io_rate(2, 1, 0, 0))

    def test_address_extraction_handles_tuple_none_and_short_tuple(self):
        self.assertEqual(("", ""), scan_processes.get_address_info(None))
        self.assertEqual(("192.0.2.1", 443), scan_processes.get_address_info(("192.0.2.1", 443)))
        self.assertEqual(("192.0.2.1", ""), scan_processes.get_address_info(("192.0.2.1",)))

    def test_ip_classification_covers_boundaries(self):
        self.assertEqual("Loopback", scan_processes.get_ip_address_type("127.0.0.1"))
        self.assertEqual("Private", scan_processes.get_ip_address_type("10.0.0.1"))
        self.assertEqual("Invalid", scan_processes.get_ip_address_type("not-an-ip"))

    def test_load_config_merges_valid_json_and_survives_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            missing = scan_processes.load_config(root / "missing.json")
            self.assertIn("wait_time", missing)
            config_path = root / "config.json"
            config_path.write_text(json.dumps({"wait_time": 7}), encoding="utf-8")
            loaded = scan_processes.load_config(config_path)
            self.assertEqual(7, loaded["wait_time"])

    def test_exports_preserve_database_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "events.db"
            connection = sqlite3.connect(database)
            connection.execute("CREATE TABLE process_events (name TEXT, value INTEGER)")
            connection.execute("INSERT INTO process_events VALUES ('alpha', 3)")
            connection.commit()
            connection.close()
            json_path = root / "events.json"
            csv_path = root / "events.csv"
            self.assertTrue(scan_processes.export_to_json(database, json_path))
            self.assertTrue(scan_processes.export_to_csv(database, csv_path))
            self.assertIn("alpha", json_path.read_text(encoding="utf-8"))
            self.assertIn("alpha", csv_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
