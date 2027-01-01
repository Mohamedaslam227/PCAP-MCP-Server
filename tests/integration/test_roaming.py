"""analyze_roaming against a capture with one client per kind of roam.

Expected values are documented in tests/fixtures/wifi/README.md. Skipped when
TShark is not installed.
"""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError, ValidationError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"
AP_ONE, AP_TWO, AP_UNHEARD = (f"00:11:22:33:77:0{number}" for number in (1, 2, 3))


def client(number: int) -> str:
    return f"da:da:da:00:00:{number:02x}"


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class RoamingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cache = TemporaryDirectory()
        cls.addClassCleanup(cache.cleanup)
        cls.repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        cls.index = SqliteIndexStore(cls.tshark, Path(cache.name), 1 << 30, 86400)
        cls.service = RoamingService(cls.repository, cls.index, load_thresholds(None))
        captures = CaptureService(cls.repository, CaptureFileSystem())
        for name in ("wifi_roaming", "wifi_connections"):
            captures.load(str(FIXTURES / f"{name}.pcap"))
        cls.result = cls.service.analyze("wifi_roaming")

    def roams(self, number: int) -> list[dict]:
        return [item for item in self.result["roams"] if item["client_mac"] == client(number)]

    def test_each_roam_is_found_and_nothing_else(self) -> None:
        counts = {number: len(self.roams(number)) for number in range(1, 9)}
        self.assertEqual(counts, {1: 1, 2: 1, 3: 1, 4: 4, 5: 1, 6: 1, 7: 0, 8: 0})
        self.assertEqual(self.result["roam_count"], 9)
        self.assertEqual(self.service.analyze("wifi_connections")["roam_count"], 0)

    def test_fast_transition(self) -> None:
        roam = self.roams(1)[0]
        self.assertEqual(roam["method"], "802.11r fast transition")
        self.assertEqual((roam["handover_ms"], roam["data_gap_ms"]), (23.0, 60.0))
        self.assertEqual((roam["from"]["bssid"], roam["from"]["channel"]), (AP_ONE, 36))
        self.assertEqual((roam["to"]["bssid"], roam["to"]["channel"]), (AP_TWO, 40))
        self.assertTrue(roam["to"]["supports_80211r"])

    def test_full_login_is_slow_and_says_why(self) -> None:
        roam = self.roams(2)[0]
        self.assertEqual((roam["method"], roam["slowest_step"]), ("full 802.1X login", "eap"))
        self.assertEqual(roam["handover_ms"], 653.0)
        finding = self.finding("ROAM-SLOW")
        self.assertEqual(finding["subject"], client(2))
        self.assertIn("this client did not use", finding["title"])

    def test_refused_roam(self) -> None:
        roam = self.roams(3)[0]
        self.assertEqual((roam["outcome"], roam["failed_step"]), ("failed", "association"))
        self.assertIsNone(roam["handover_ms"])
        self.assertIsNone(roam["method"])
        self.assertIn("status 17", self.finding("ROAM-FAILED")["title"])

    def test_ping_pong(self) -> None:
        finding = self.finding("ROAM-PING-PONG")
        self.assertEqual(finding["subject"], client(4))
        self.assertEqual(finding["metrics"], {"returns": 3, "roams": 4})

    def test_roam_without_a_captured_handshake(self) -> None:
        roam = self.roams(5)[0]
        self.assertFalse(roam["handshake_captured"])
        self.assertIsNone(roam["handover_ms"])
        self.assertEqual(roam["data_gap_ms"], 500.0)

    def test_roam_from_an_ap_on_an_uncaptured_channel(self) -> None:
        roam = self.roams(6)[0]
        self.assertEqual(roam["from"]["bssid"], AP_UNHEARD)
        self.assertIsNone(roam["from"]["channel"])

    def test_findings_match_wireshark(self) -> None:
        self.assertEqual(len(self.result["findings"]), 3)
        for finding in self.result["findings"]:
            with self.subTest(finding["id"]):
                evidence = finding["evidence"]
                rows = self.tshark.iter_fields(
                    self.repository.get("wifi_roaming"),
                    ["frame.number"],
                    evidence["display_filter"],
                )
                frames = [int(row["frame.number"]) for row in rows]
                self.assertEqual(len(frames), evidence["frame_count"])
                self.assertEqual(frames[:5], evidence["example_frames"])

    def test_one_client_limit_and_thresholds(self) -> None:
        one = self.service.analyze("wifi_roaming", client(4).upper().replace(":", "-"), limit=2)
        self.assertEqual((one["roam_count"], len(one["roams"]), one["truncated"]), (4, 2, True))
        self.assertEqual([item["id"] for item in one["findings"]], ["ROAM-PING-PONG"])
        relaxed = {**load_thresholds(None), "slow_roam_ms": 1000, "ping_pong_seconds": 1}
        findings = RoamingService(self.repository, self.index, relaxed).analyze("wifi_roaming")
        self.assertEqual([item["id"] for item in findings["findings"]], ["ROAM-FAILED"])
        with self.assertRaises(ValidationError):
            self.service.analyze("wifi_roaming", "not-a-mac")

    def finding(self, finding_id: str) -> dict:
        found = [item for item in self.result["findings"] if item["id"] == finding_id]
        self.assertEqual(len(found), 1)
        return found[0]


if __name__ == "__main__":
    unittest.main()
