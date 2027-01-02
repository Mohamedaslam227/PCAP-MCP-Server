"""End-to-end tests against real TShark and the generated Wi-Fi fixture.

Expected values are documented in tests/fixtures/wifi/README.md. Skipped when
TShark is not installed.
"""

import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.index.store import cache_usage, clear_cache
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.capture_slice import write_slice
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.analysis_service import AnalysisService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.export_service import ExportService
from pcapiq.application.services.packet_service import PacketService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "wifi" / "wifi_office.pcap"
DAY = 24 * 3600.0


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class WifiFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cache = TemporaryDirectory()
        repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        index = SqliteIndexStore(cls.tshark, Path(cls.cache.name), 512 * 1024 * 1024, DAY)
        cls.capture = CaptureService(repository, CaptureFileSystem())
        cls.analysis = AnalysisService(repository, cls.tshark, index)
        cls.packets = PacketService(repository, cls.tshark)
        cls.wifi = WifiService(repository, index, load_thresholds(None))
        cls.capture.load(str(FIXTURE), "office")
        cls.capture_info = repository.get("office")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cache.cleanup()

    def count_matches(self, display_filter: str) -> int:
        return sum(
            1 for _ in self.tshark.iter_fields(self.capture_info, ["frame.number"], display_filter)
        )

    def assert_evidence_matches_wireshark(self, findings: list[dict]) -> None:
        for finding in findings:
            evidence = finding["evidence"]
            with self.subTest(finding=finding["id"], subject=finding["subject"]):
                self.assertGreater(evidence["frame_count"], 0)
                self.assertEqual(
                    self.count_matches(evidence["display_filter"]), evidence["frame_count"]
                )
                self.assertLessEqual(len(evidence["example_frames"]), 5)

    def test_overview_uses_index(self) -> None:
        overview = self.analysis.overview("office")
        self.assertEqual(overview["packet_count"], 362)
        self.assertIn("eapol", overview["protocols"])
        self.assertAlmostEqual(overview["duration_seconds"], 2.429, places=3)
        self.assertEqual(overview["packet_size"]["minimum"], 41)
        self.assertGreater(overview["total_bytes"], 0)

    def test_networks(self) -> None:
        result = self.wifi.networks("office")
        networks = {item["bssid"]: item for item in result["networks"]}
        self.assertEqual(len(networks), 4)
        self.assertEqual(networks["00:11:22:33:44:01"]["ssid"], "CorpNet")
        self.assertEqual(networks["00:11:22:33:44:01"]["security"], "WPA2-Personal (PSK)")
        self.assertEqual(networks["00:11:22:33:44:01"]["band"], "5 GHz")
        self.assertEqual(networks["00:11:22:33:44:02"]["security"], "Open")
        self.assertTrue(networks["00:11:22:33:44:03"]["hidden_ssid"])
        self.assertEqual(networks["00:11:22:33:44:04"]["security"], "WEP")
        corp = networks["00:11:22:33:44:01"]
        self.assertEqual(corp["management_frame_protection"], "optional")
        self.assertTrue(corp["fast_transition_80211r"])
        self.assertEqual(
            corp["ap_reported_load"],
            {
                "maximum_stations": 7,
                "channel_utilization_percent": {"average": 50.2, "maximum": 50.2},
            },
        )
        hidden = networks["00:11:22:33:44:03"]
        self.assertEqual(hidden["management_frame_protection"], "none")
        self.assertFalse(hidden["fast_transition_80211r"])
        self.assertIsNone(hidden["ap_reported_load"])
        self.assertIsNone(networks["00:11:22:33:44:02"]["management_frame_protection"])
        ids = {(item["id"], item["subject"]) for item in result["findings"]}
        self.assertEqual(
            ids,
            {
                ("SEC-WEP", "00:11:22:33:44:04"),
                ("SEC-UNENCRYPTED-DATA", "00:11:22:33:44:01"),
                ("SEC-OPEN-NETWORK", "00:11:22:33:44:02"),
                ("CFG-FT-WITHOUT-KEY-TYPE", "00:11:22:33:44:01"),
                ("CFG-HIDDEN-SSID", "00:11:22:33:44:03"),
                ("SEC-NO-PMF", "00:11:22:33:44:03"),
                ("RF-WEAK-AP-SIGNAL", "00:11:22:33:44:03"),
                ("RF-WEAK-AP-SIGNAL", "00:11:22:33:44:04"),
            },
        )
        self.assertEqual(result["findings"][0]["severity"], "critical")
        readable = next(item for item in result["findings"] if item["id"] == "SEC-UNENCRYPTED-DATA")
        self.assertEqual(readable["metrics"], {"frames": 250, "senders": 3})
        self.assert_evidence_matches_wireshark(result["findings"])

    def test_clients(self) -> None:
        result = self.wifi.clients("office")
        clients = {item["mac"]: item for item in result["clients"]}
        self.assertEqual(
            set(clients), {"aa:aa:aa:00:00:01", "aa:aa:aa:00:00:02", "aa:aa:aa:00:00:03"}
        )
        self.assertEqual(clients["aa:aa:aa:00:00:01"]["handshake_messages_seen"], [1, 2, 3, 4])
        self.assertEqual(clients["aa:aa:aa:00:00:03"]["handshake_messages_seen"], [1, 2])
        self.assertEqual(clients["aa:aa:aa:00:00:02"]["disconnects"][0]["reason_code"], 4)

        by_client: dict[str, set[str]] = {}
        for finding in result["findings"]:
            by_client.setdefault(finding["subject"], set()).add(finding["id"])
        self.assertNotIn("aa:aa:aa:00:00:01", by_client)  # healthy client: no findings
        self.assertEqual(
            by_client["aa:aa:aa:00:00:02"],
            {"RF-LOW-CLIENT-SIGNAL", "MAC-HIGH-RETRY", "CONN-DISCONNECT"},
        )
        self.assertEqual(
            by_client["aa:aa:aa:00:00:03"], {"SEC-HANDSHAKE-INCOMPLETE", "CONN-DISCONNECT"}
        )
        self.assertEqual(result["thresholds_used"]["low_signal_dbm"], -70)
        self.assert_evidence_matches_wireshark(result["findings"])

    def test_clients_filtered_by_bssid(self) -> None:
        self.assertEqual(self.wifi.clients("office", bssid="00-11-22-33-44-01")["total_clients"], 3)
        self.assertEqual(self.wifi.clients("office", bssid="00:11:22:33:44:02")["total_clients"], 0)

    def test_thresholds_change_verdicts(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "thresholds.toml"
            path.write_text(
                "[thresholds]\nlow_signal_dbm = -85\nhigh_retry_rate = 0.5\n", encoding="utf-8"
            )
            relaxed = WifiService(
                self.wifi._repository, self.wifi._index, load_thresholds(str(path))
            )
            ids = {item["id"] for item in relaxed.clients("office")["findings"]}
        self.assertNotIn("RF-LOW-CLIENT-SIGNAL", ids)
        self.assertNotIn("MAC-HIGH-RETRY", ids)

    def test_filter_returns_info_column_and_stops_at_limit(self) -> None:
        result = self.packets.filter("office", "eapol", 3)
        self.assertTrue(result["truncated"])
        self.assertEqual([item["summary"] for item in result["packets"]][0], "Key (Message 1 of 4)")

    def test_dissect_uses_wireshark_field_names(self) -> None:
        result = self.packets.dissect("office", 12, ["eapol"])
        packet = result["packet"]
        self.assertEqual(list(packet["layers"]), ["eapol"])
        self.assertEqual(packet["layers"]["eapol"]["wlan_rsna_eapol.keydes.msgnr"], "2")
        self.assertAlmostEqual(packet["timestamp"], 1734500000.084, places=3)
        self.assertFalse(self.packets.dissect("office", 99999)["found"])

    def test_related_packets_without_pyshark(self) -> None:
        result = self.packets.related("office", 12, 5, 50)
        self.assertEqual(result["correlation"]["method"], "wlan.client_bssid")
        self.assertGreater(result["packet_count"], 1)

    def test_index_stores_the_same_summaries_tshark_prints(self) -> None:
        info = self.tshark.info_column_field()
        expected = [
            (int(row["frame.number"]), row[info])
            for row in self.tshark.iter_fields(self.capture_info, ["frame.number", info])
        ]
        with self.wifi._index.get(self.capture_info).connect() as db:
            stored = [tuple(row) for row in db.execute("SELECT number, info FROM packets")]
            airtime = db.execute("SELECT COUNT(*) FROM packets WHERE duration_us > 0").fetchone()[0]
        self.assertEqual(len(stored), 362)
        self.assertEqual(stored, expected)
        self.assertEqual(airtime, 362)

    def test_indexed_lookups_match_tshark(self) -> None:
        self.wifi._index.get(self.capture_info)
        indexed = PacketService(self.wifi._repository, self.tshark, self.wifi._index)
        start = 1734500000.084  # exactly frame 12's timestamp: ranges are inclusive
        lookups = {
            "frames": lambda s: s.between_frames("office", 300, 340, 20),
            "time": lambda s: s.by_time_range("office", start, start + 0.01),
            "client": lambda s: s.client_packets("office", "aa:aa:aa:00:00:02", 50),
            "ap": lambda s: s.ap_packets("office", "00:11:22:33:44:02"),
            "flow": lambda s: s.flow("office", "udp", 0),
            "eapol": lambda s: s.transaction("office", "eapol", "aa:aa:aa:00:00:03"),
            "timeline": lambda s: s.timeline("office", "", 30),
            "related, Wi-Fi": lambda s: s.related("office", 12, 5, 50),
            "related, UDP": lambda s: s.related("office", 200, 5, 50),
            "related, beacon": lambda s: s.related("office", 1, 5, 50),
            "no match": lambda s: s.client_packets("office", "11:11:11:11:11:11"),
            "no such frame": lambda s: s.related("office", 99999),
        }
        for name, lookup in lookups.items():
            with self.subTest(name):
                expected = lookup(self.packets)  # no index: always TShark
                with patch.object(
                    TsharkClient, "iter_fields", side_effect=AssertionError("TShark was used")
                ) as tshark:
                    if name == "no such frame":
                        tshark.side_effect = lambda *_, **__: iter(())
                    self.assertEqual(lookup(indexed), expected)
        self.assertEqual(
            indexed.by_time_range("office", start, start)["packets"][0]["frame_number"], 12
        )

    def test_sliced_dissection_matches_full_dissection(self) -> None:
        self.wifi._index.get(self.capture_info)
        indexed = PacketService(self.wifi._repository, self.tshark, self.wifi._index)
        with self.wifi._index.get(self.capture_info).connect() as db:
            beacon, deauth = (
                db.execute("SELECT MAX(number) FROM packets WHERE subtype = ?", (kind,)).fetchone()[
                    0
                ]
                for kind in (0x08, 0x0C)
            )
            retry = db.execute("SELECT MAX(number) FROM packets WHERE retry = 1").fetchone()[0]
        with (
            patch("pcapiq.adapters.tshark.client.SLICE_CONTEXT_FRAMES", 5),
            patch("pcapiq.adapters.tshark.client.write_slice", wraps=write_slice) as sliced,
        ):
            for frame in (beacon, deauth):
                with self.subTest(frame):
                    self.assertEqual(
                        indexed.dissect("office", frame), self.packets.dissect("office", frame)
                    )
            self.assertEqual(sliced.call_count, 2)
            indexed.dissect("office", retry)  # links to an earlier frame by number
            self.assertEqual(sliced.call_count, 2)

    def test_lookups_use_tshark_until_the_index_exists(self) -> None:
        with TemporaryDirectory() as directory:
            store = SqliteIndexStore(self.tshark, Path(directory), 1 << 30, DAY)
            packets = PacketService(self.wifi._repository, self.tshark, store)
            self.assertEqual(packets.between_frames("office", 1, 5)["packet_count"], 5)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_index_is_reused(self) -> None:
        self.analysis.overview("office")
        cached = list(Path(self.cache.name).glob("*.sqlite"))
        self.assertEqual(len(cached), 1)
        self.analysis.time_range("office", 5)
        self.assertEqual(list(Path(self.cache.name).glob("*.sqlite")), cached)


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class ValidationTests(unittest.TestCase):
    def test_every_count_matches_its_display_filter(self) -> None:
        # Damage the fixture: cut some frames short and overwrite the end of others.
        data = FIXTURE.read_bytes()
        damaged, position, number = data[:24], 24, 0
        while position < len(data):
            seconds, fraction, captured, length = struct.unpack_from("<IIII", data, position)
            frame = data[position + 16 : position + 16 + captured]
            position += 16 + captured
            number += 1
            if number % 10 == 0:
                frame = frame[: len(frame) // 2]
            elif number % 17 == 0:
                frame = frame[:60] + b"\xff" * len(frame[60:])
            damaged += struct.pack("<IIII", seconds, fraction, len(frame), length) + frame

        with TemporaryDirectory() as directory:
            path = Path(directory) / "damaged.pcap"
            path.write_bytes(damaged)
            repository = InMemoryCaptureRepository()
            tshark = TsharkClient(ProcessRunner(120))
            CaptureService(repository, CaptureFileSystem()).load(str(path), "damaged")
            store = SqliteIndexStore(tshark, Path(directory), 1 << 30, DAY)
            result = AnalysisService(repository, tshark, store).validate("damaged", 3)
            self.assertFalse(result["valid"])
            self.assertEqual(result["issues"]["truncated_packets"]["count"], 36)
            self.assertGreater(result["issues"]["malformed_packets"]["count"], 0)
            for name, issue in result["issues"].items():
                if "display_filter" not in issue:
                    continue
                with self.subTest(name):
                    frames = [
                        int(row["frame.number"])
                        for row in tshark.iter_fields(
                            repository.get("damaged"), ["frame.number"], issue["display_filter"]
                        )
                    ]
                    self.assertEqual(issue["count"], len(frames))
                    self.assertEqual(issue["example_frames"], frames[:3])


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class NoSecretsOnCommandLineTests(unittest.TestCase):
    def test_keys_are_not_in_argv(self) -> None:
        captured: list[list[str]] = []
        original = subprocess.Popen.__init__

        def spy(self: subprocess.Popen, args, *rest, **kwargs):  # type: ignore[no-untyped-def]
            captured.append([str(item) for item in args])
            return original(self, args, *rest, **kwargs)

        subprocess.Popen.__init__ = spy  # type: ignore[method-assign]
        try:
            repository = InMemoryCaptureRepository()
            capture = CaptureService(repository, CaptureFileSystem())
            packets = PacketService(repository, TsharkClient(ProcessRunner(60)))
            capture.load(str(FIXTURE), "office")
            capture.set_decryption_keys(
                "office", [{"key_type": "wpa-pwd", "value": "S3cretPass:CorpNet"}]
            )
            packets.filter("office", "eapol", 2)
        finally:
            subprocess.Popen.__init__ = original  # type: ignore[method-assign]
        self.assertTrue(captured)
        self.assertFalse(any("S3cretPass" in arg for args in captured for arg in args))

    def test_tshark_reads_captures_from_stdin_not_by_path(self) -> None:
        # Confined installs (Ubuntu 26.04's AppArmor profile) stop TShark from
        # opening files in user folders, so the path must never reach TShark.
        captured: list[list[str]] = []
        original = subprocess.Popen.__init__

        def spy(self: subprocess.Popen, args, *rest, **kwargs):  # type: ignore[no-untyped-def]
            captured.append([str(item) for item in args])
            return original(self, args, *rest, **kwargs)

        subprocess.Popen.__init__ = spy  # type: ignore[method-assign]
        try:
            repository = InMemoryCaptureRepository()
            CaptureService(repository, CaptureFileSystem()).load(str(FIXTURE), "office")
            packets = PacketService(repository, TsharkClient(ProcessRunner(60)))
            packets.filter("office", "eapol", 2)
            packets.dissect("office", 1)
        finally:
            subprocess.Popen.__init__ = original  # type: ignore[method-assign]
        tshark_runs = [args for args in captured if "-r" in args]
        self.assertTrue(tshark_runs)
        for args in tshark_runs:
            self.assertEqual(args[args.index("-r") + 1], "-")
            self.assertNotIn(str(FIXTURE), args)


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class ExportTests(unittest.TestCase):
    def test_export_writes_only_matching_frames(self) -> None:
        tshark = TsharkClient(ProcessRunner(60))
        repository = InMemoryCaptureRepository()
        files = CaptureFileSystem()
        CaptureService(repository, files).load(str(FIXTURE), "office")
        export = ExportService(repository, files, tshark)
        with TemporaryDirectory() as directory:
            output = Path(directory) / "eapol.pcapng"
            export.export_filtered("office", "eapol", str(output))
            self.assertGreater(output.stat().st_size, 0)
            CaptureService(repository, files).load(str(output), "exported")
            exported = repository.get("exported")
            frames = list(tshark.iter_fields(exported, ["eapol.type"]))
            original = list(tshark.iter_fields(repository.get("office"), ["frame.number"], "eapol"))
            self.assertEqual(len(frames), len(original))
            self.assertTrue(all(frame["eapol.type"] for frame in frames))


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class IndexCacheLifecycleTests(unittest.TestCase):
    """One index file per capture, and none outlives its time-to-live."""

    def setUp(self) -> None:
        self.directory = TemporaryDirectory()
        self.cache = Path(self.directory.name)
        self.repository = InMemoryCaptureRepository()
        self.store = SqliteIndexStore(TsharkClient(ProcessRunner(120)), self.cache, 1 << 30, DAY)
        self.capture = CaptureService(self.repository, CaptureFileSystem(), self.store)
        self.capture.load(str(FIXTURE), "office")

    def tearDown(self) -> None:
        self.directory.cleanup()

    def index_files(self) -> list[Path]:
        return sorted(self.cache.glob("*.sqlite"))

    def age(self, path: Path, hours: float) -> None:
        then = time.time() - hours * 3600
        os.utime(path, (then, then))

    def test_one_readable_index_file_per_capture_reused(self) -> None:
        first = self.store.get(self.repository.get("office"))
        second = self.store.get(self.repository.get("office"))
        self.assertEqual(first.path, second.path)
        self.assertEqual([path.name for path in self.index_files()], [first.path.name])
        self.assertTrue(first.path.name.startswith("wifi_office-"))
        self.assertEqual(cache_usage(self.cache)[0], 1)

    def test_expired_index_is_purged(self) -> None:
        path = self.store.get(self.repository.get("office")).path
        self.age(path, 23)
        self.assertEqual(self.store.purge_expired(), 0)
        self.age(path, 25)
        self.assertEqual(self.store.purge_expired(), 1)
        self.assertEqual(self.index_files(), [])

    def test_expired_index_is_rebuilt_not_reused(self) -> None:
        path = self.store.get(self.repository.get("office")).path
        self.age(path, 25)
        rebuilt = self.store.get(self.repository.get("office"))
        self.assertIsNotNone(rebuilt.build_seconds)  # freshly built
        self.assertLess(time.time() - rebuilt.path.stat().st_mtime, 3600)

    def test_unload_deletes_index_only_when_file_unused(self) -> None:
        self.capture.load(str(FIXTURE), "office-copy")
        self.store.get(self.repository.get("office"))
        self.assertFalse(self.capture.unload("office")["index_deleted"])
        self.assertEqual(len(self.index_files()), 1)  # still used by office-copy
        self.assertTrue(self.capture.unload("office-copy")["index_deleted"])
        self.assertEqual(self.index_files(), [])
        self.assertTrue(FIXTURE.is_file())  # the capture itself is never touched

    def test_clean_deletes_everything(self) -> None:
        self.store.get(self.repository.get("office"))
        deleted, freed = clear_cache(self.cache)
        self.assertEqual(deleted, 1)
        self.assertGreater(freed, 0)
        self.assertEqual(self.index_files(), [])


if __name__ == "__main__":
    unittest.main()
