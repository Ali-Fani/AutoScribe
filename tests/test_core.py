import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import main
from app_data import migrate_portable_data


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "windscribe_results.db"
        db_path = patch.object(main, "DB_FILE", self.file)
        db_path.start()
        self.addCleanup(db_path.stop)

    def open_db(self):
        db = main.DatabaseManager()
        self.addCleanup(db.close)
        return db

    def test_resume_only_matches_an_incomplete_run_and_retains_history(self):
        db = self.open_db()
        first = db.open_run("Manual", '{"ping_host":"old"}', False)
        second = db.open_run("Manual", '{"ping_host":"new"}', True)
        self.assertNotEqual(first, second)
        self.assertEqual(second, db.open_run("Manual", '{"ping_host":"new"}', True))
        db.record_result(second, "Besa", "Tirana", "Albania", "wireguard", 443,
                         "UNVERIFIED", 1, None, 100, "Manual")
        db.finish_run(second, 2)
        self.assertEqual(second, db.open_run("Manual", '{"ping_host":"new"}', True))
        self.assertEqual({("Besa", "Tirana", "Albania", "wireguard", 443)}, db.tested_routes(second))
        self.assertEqual([], db.fetch_results(first))
        db.finish_run(second, 1)
        third = db.open_run("Manual", '{"ping_host":"new"}', True)
        self.assertNotIn(third, (first, second))
        self.assertEqual(1, len(db.fetch_results(second)))

    def test_migrates_an_older_database_without_packet_loss(self):
        with sqlite3.connect(self.file) as legacy:
            legacy.execute("""
                CREATE TABLE tests (id INTEGER PRIMARY KEY, location TEXT, city TEXT, country TEXT,
                    protocol TEXT, port INTEGER, status TEXT, duration REAL, ping REAL,
                    profile_name TEXT, timestamp TEXT)
            """)
            legacy.execute("""
                INSERT INTO tests VALUES
                (5, 'Besa', 'Tirana', 'Albania', 'wireguard', 443, 'SUCCESS', 1, 23, 'Example', '2025-01-01')
            """)
        legacy.close()
        db = self.open_db()
        run_id, _, _, legacy = db.list_runs()[0]
        self.assertTrue(legacy)
        self.assertEqual(("Tirana", "Besa", "Albania", "wireguard", 443, "SUCCESS", 1, 23, None),
                         db.fetch_results(run_id)[0])
        self.assertEqual(1, len(self.open_db().list_runs()))

    def test_portable_data_migration_preserves_existing_user_data(self):
        target = self.root / "user-data"
        (self.root / "config.json").write_text('{"old": true}', encoding="utf-8")
        target.mkdir()
        (target / "config.json").write_text('{"new": true}', encoding="utf-8")
        db = self.open_db()
        db.open_run("Manual", "{}", False)
        migrate_portable_data(self.root, target)
        self.assertEqual('{"new": true}', (target / "config.json").read_text(encoding="utf-8"))
        with patch.object(main, "DB_FILE", target / self.file.name):
            self.assertEqual(db.list_runs(), self.open_db().list_runs())
        self.assertTrue(self.file.exists())


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.worker = main.WindscribeWorker.__new__(main.WindscribeWorker)
        self.worker.app = Mock()
        self.worker.db = Mock()
        self.worker.db.tested_routes.return_value = set()
        self.worker.pinger = Mock()
        self.worker.stop_event = threading.Event()

    def test_disconnect_preserves_windscribe_firewall(self):
        self.worker.run_cli = Mock(side_effect=[
            (0, "Connection: Connected to Tirana - Besa\nFirewall: On"),
            (0, ""),
            (0, "Connection: Disconnected\nFirewall: On"),
        ])
        self.assertTrue(self.worker.ensure_disconnected())
        self.assertEqual([["status"], ["disconnect", "-n"], ["status"]],
                         [call.args[0] for call in self.worker.run_cli.call_args_list])

    def test_requested_nickname_must_match_connected_datacenter_and_protocol(self):
        self.worker.run_cli = Mock(side_effect=[
            (0, ""), (0, "Connection: Connected to Tirana - Fergese\nProtocol: WireGuard:443"),
        ])
        self.assertEqual("INVALID_LOC", self.worker.connect_route("Tirana", "Besa", "wireguard:443", 3)[0])
        self.assertEqual(["connect", "-n", "Besa", "wireguard:443"], self.worker.run_cli.call_args_list[0].args[0])

        self.worker.run_cli.side_effect = [
            (0, ""), (0, "Connection: Connected to Tirana - Besa\nProtocol: UDP:443"),
        ]
        self.assertEqual("FAILURE", self.worker.connect_route("Tirana", "Besa", "wireguard:443", 3)[0])

        self.worker.run_cli.side_effect = [
            (0, ""), (0, "Connection: Connected to Tirana - Besa (checking the connection)\nProtocol: WireGuard:443"),
        ]
        self.assertEqual("CONNECTED", self.worker.connect_route("Tirana", "Besa", "wireguard:443", 3)[0])

    def test_connect_and_status_share_one_deadline(self):
        worker = self.worker
        worker.cli_cmd = "fake-windscribe"
        now = [100.0]
        remaining = []

        def fake_process(cmd, budget, cancel):
            remaining.append(budget)
            if cmd[1] == "connect":
                now[0] += 2.5
                return Mock(returncode=0, stdout="", stderr="")
            now[0] += 0.6
            return Mock(returncode=0, stdout="Connection: Connected to Tirana - Besa\nProtocol: WireGuard:443")

        with patch.object(main, "run_process", side_effect=fake_process):
            with patch.object(main.time, "monotonic", side_effect=lambda: now[0]):
                self.assertEqual("FAILURE", worker.connect_route("Tirana", "Besa", "wireguard:443", 3)[0])
        self.assertEqual([3.0, 0.5], remaining)

    def test_no_reply_is_not_kept_as_success(self):
        worker = self.worker
        worker.ensure_disconnected = Mock(return_value=True)
        worker.connect_route = Mock(return_value=("CONNECTED", 1.0))
        worker.pinger.run.return_value = (None, "no replies")
        worker._finish = Mock()
        task = ({"city": "Tirana", "location": "Besa", "country": "Albania"}, "wireguard", 443)
        worker._run([task], {"run_id": 1, "profile_name": "Manual", "timeout": 3, "settle": 0,
                             "ping_host": "1.1.1.1", "ping_count": 1, "stop_on_success": True})
        self.assertEqual(("UNVERIFIED", 1.0, None, 100), worker.db.record_result.call_args.args[6:10])
        self.assertIsNone(worker._finish.call_args.args[1])
        worker.ensure_disconnected.assert_called_with(cancellable=False, force_request=True)

    def test_ping_accepts_ipv6_reply_without_ttl(self):
        self.assertEqual([12.0], main.PingRunner.parse(
            "Reply from 2001:db8::1: time=12ms\nMinimum = 12ms, Maximum = 12ms, Average = 12ms"))


if __name__ == "__main__":
    unittest.main()
