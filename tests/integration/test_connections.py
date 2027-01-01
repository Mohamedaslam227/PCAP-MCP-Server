"""diagnose_client_connection against captures with known outcomes.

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
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError, ValidationError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class ConnectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cache = TemporaryDirectory()
        cls.addClassCleanup(cls.cache.cleanup)
        cls.repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        index = SqliteIndexStore(cls.tshark, Path(cls.cache.name), 1 << 30, 86400)
        cls.service = ConnectionService(cls.repository, index, load_thresholds(None))
        captures = CaptureService(cls.repository, CaptureFileSystem())
        for name in ("wifi_connections", "wifi_office"):
            captures.load(str(FIXTURES / f"{name}.pcap"))

    def diagnose(self, number: int, limit: int = 20) -> dict:
        return self.service.diagnose("wifi_connections", f"ba:ba:ba:00:00:{number:02x}", limit)

    def steps(self, attempt: dict) -> dict[str, dict]:
        return {step["step"]: step for step in attempt["steps"]}

    def assert_evidence_matches_wireshark(self, result: dict) -> None:
        capture = self.repository.get(result["capture_id"])
        for finding in result["findings"]:
            evidence = finding["evidence"]
            frames = [
                int(row["frame.number"])
                for row in self.tshark.iter_fields(
                    capture, ["frame.number"], evidence["display_filter"]
                )
            ]
            self.assertEqual(len(frames), evidence["frame_count"], finding["title"])
            self.assertEqual(frames[:5], evidence["example_frames"])

    def test_each_failure_is_blamed_on_the_right_step(self) -> None:
        expected = {
            2: ("eap", "EAP-Failure"),
            3: ("association", "status 17 (AP is full"),
            4: ("authentication", "wrong WPA3 password"),
            5: ("dhcp", "no DHCP server answered 3 request(s)"),
            7: ("authentication", "never answered 3 authentication request(s)"),
        }
        for number, (step, text) in expected.items():
            with self.subTest(client=number):
                result = self.diagnose(number)
                self.assertEqual(result["outcomes"], {"connected": 0, "failed": 1, "incomplete": 0})
                attempt = result["attempts"][0]
                self.assertEqual(attempt["failed_step"], step)
                self.assertIn(text, attempt["diagnosis"])
                self.assertEqual(
                    [item["id"] for item in result["findings"]], ["CONN-ATTEMPT-FAILED"]
                )
                self.assert_evidence_matches_wireshark(result)

    def test_slow_radius_is_separated_from_the_client(self) -> None:
        result = self.diagnose(1)
        attempt = result["attempts"][0]
        self.assertEqual(attempt["outcome"], "connected")
        self.assertEqual(attempt["slowest_step"], "eap")
        eap = self.steps(attempt)["eap"]
        self.assertEqual(eap["method"], "PEAP")
        self.assertAlmostEqual(eap["waiting_on_network_ms"], 2705, delta=1)
        self.assertAlmostEqual(eap["waiting_on_client_ms"], 20, delta=1)
        self.assertEqual([item["id"] for item in result["findings"]], ["CONN-SLOW-JOIN"])
        self.assert_evidence_matches_wireshark(result)

    def test_broadcast_dhcp_answers_are_found(self) -> None:
        result = self.diagnose(6)
        attempt = result["attempts"][0]
        self.assertEqual(attempt["outcome"], "connected")
        self.assertEqual(
            self.steps(attempt)["dhcp"]["messages"], ["Discover", "Offer", "Request", "ACK"]
        )
        self.assertIsNotNone(attempt["first_data_frame"])
        self.assertEqual(result["findings"], [])

    def test_wrong_passphrase_then_success_is_two_attempts(self) -> None:
        result = self.diagnose(8)
        self.assertEqual(result["outcomes"], {"connected": 1, "failed": 1, "incomplete": 0})
        first, second = result["attempts"]
        self.assertIn("wrong passphrase", first["diagnosis"])
        self.assertEqual(first["disconnect"]["reason_code"], 15)
        self.assertEqual(second["outcome"], "connected")
        self.assert_evidence_matches_wireshark(result)

        limited = self.diagnose(8, limit=1)
        self.assertTrue(limited["truncated"])
        self.assertEqual(limited["outcomes"], result["outcomes"])
        self.assertEqual(len(limited["attempts"]), 1)

    def test_healthy_client_has_no_findings(self) -> None:
        result = self.service.diagnose("wifi_office", "AA-AA-AA-00-00-01")
        self.assertEqual(result["outcomes"]["connected"], 1)
        self.assertEqual(result["findings"], [])

    def test_unknown_and_invalid_clients(self) -> None:
        unknown = self.service.diagnose("wifi_office", "12:34:56:78:9a:bc")
        self.assertFalse(unknown["found"])
        self.assertEqual(unknown["attempts"], [])
        with self.assertRaises(ValidationError):
            self.service.diagnose("wifi_office", "not a mac")


if __name__ == "__main__":
    unittest.main()
