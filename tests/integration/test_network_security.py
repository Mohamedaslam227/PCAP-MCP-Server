"""Security findings of get_wifi_networks against a capture with a staged attack.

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
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"
ATTACKED, CAFE = "00:11:22:33:88:01", "00:11:22:33:88:06"


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class NetworkSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cache = TemporaryDirectory()
        cls.addClassCleanup(cache.cleanup)
        cls.repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        cls.index = SqliteIndexStore(cls.tshark, Path(cache.name), 1 << 30, 86400)
        cls.service = WifiService(cls.repository, cls.index, load_thresholds(None))
        captures = CaptureService(cls.repository, CaptureFileSystem())
        captures.load(str(FIXTURES / "wifi_security.pcap"), "attack")
        cls.findings = cls.service.networks("attack")["findings"]

    def by_subject(self, finding_id: str) -> dict[str, dict]:
        return {item["subject"]: item for item in self.findings if item["id"] == finding_id}

    def test_floods_are_told_apart_from_normal_disconnects(self) -> None:
        floods = self.by_subject("SEC-DEAUTH-FLOOD")
        self.assertEqual(set(floods), {ATTACKED, CAFE})
        forged, unclear = floods[ATTACKED], floods[CAFE]
        self.assertEqual((forged["severity"], forged["confidence"]), ("critical", "high"))
        self.assertIn("32 dB stronger", forged["title"])
        self.assertIn("no management frame protection", forged["title"])
        self.assertEqual(forged["metrics"]["frames"], 40)
        self.assertEqual((unclear["severity"], unclear["confidence"]), ("warning", "heuristic"))
        self.assertEqual(unclear["metrics"]["most_within_one_second"], 15)
        self.assertNotIn("no management frame protection", unclear["title"])

    def test_mixed_security(self) -> None:
        mixed = self.by_subject("SEC-MIXED-SECURITY")
        self.assertEqual(
            {ssid: item["severity"] for ssid, item in mixed.items()},
            {"Office": "critical", "Home": "info"},
        )
        # The evidence points at the unencrypted AP, not at the two normal ones.
        self.assertIn("00:11:22:33:88:03", mixed["Office"]["evidence"]["display_filter"])
        self.assertEqual(mixed["Office"]["evidence"]["frame_count"], 20)

    def test_missing_protection_is_reported_once(self) -> None:
        missing = [item for item in self.findings if item["id"] == "SEC-NO-PMF"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["metrics"], {"access_points": 3})
        self.assertIn("'Home', 'Office'", missing[0]["title"])

    def test_findings_cover_networks_beyond_the_limit(self) -> None:
        limited = self.service.networks("attack", limit=1)
        ids = {item["id"] for item in limited["findings"]}
        self.assertLessEqual({"SEC-DEAUTH-FLOOD", "SEC-MIXED-SECURITY", "SEC-NO-PMF"}, ids)

    def test_threshold_applies(self) -> None:
        relaxed = {**load_thresholds(None), "deauth_flood_per_second": 50}
        findings = WifiService(self.repository, self.index, relaxed).networks("attack")["findings"]
        self.assertNotIn("SEC-DEAUTH-FLOOD", {item["id"] for item in findings})

    def test_findings_match_wireshark(self) -> None:
        for finding in self.findings:
            with self.subTest(finding["id"], subject=finding["subject"]):
                evidence = finding["evidence"]
                rows = self.tshark.iter_fields(
                    self.repository.get("attack"), ["frame.number"], evidence["display_filter"]
                )
                frames = [int(row["frame.number"]) for row in rows]
                self.assertEqual(len(frames), evidence["frame_count"])
                self.assertEqual(frames[:5], evidence["example_frames"])


if __name__ == "__main__":
    unittest.main()
