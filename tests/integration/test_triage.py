"""diagnose_capture against captures whose problems are known.

Expected values are documented in tests/fixtures/wifi/README.md. Skipped when
TShark is not installed.
"""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.api.tools.registry import TOOL_SPECS
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.triage_service import KINDS, TriageService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError
from pcapiq.schemas.findings import SEVERITY_ORDER

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"
SERVICES = Path(__file__).resolve().parents[2] / "src/pcapiq/application/services"
NAMES = ("connections", "airtime", "roaming", "security", "office")


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


class KindTests(unittest.TestCase):
    def test_every_finding_has_a_kind_and_every_kind_a_real_tool(self) -> None:
        source = "".join(path.read_text(encoding="utf-8") for path in SERVICES.glob("*.py"))
        self.assertEqual(set(re.findall(r'id="([A-Z0-9-]+)"', source)), set(KINDS))
        tools = {spec.name for spec in TOOL_SPECS}
        self.assertLessEqual({kind.tool for kind in KINDS.values()}, tools)


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class TriageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cache = TemporaryDirectory()
        cls.addClassCleanup(cache.cleanup)
        cls.folder = Path(cache.name)
        cls.repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        index = SqliteIndexStore(cls.tshark, cls.folder / "index", 1 << 30, 86400)
        parts = (cls.repository, index, load_thresholds(None))
        cls.connection = ConnectionService(*parts)
        cls.service = TriageService(
            cls.repository,
            index,
            WifiService(*parts),
            cls.connection,
            AirtimeService(*parts),
            RoamingService(*parts),
        )
        cls.captures = CaptureService(cls.repository, CaptureFileSystem())
        for name in NAMES:
            cls.captures.load(str(FIXTURES / f"wifi_{name}.pcap"), name)
        cls.results = {name: cls.service.diagnose(name) for name in NAMES}

    def test_worst_problem_comes_first(self) -> None:
        for name, result in self.results.items():
            with self.subTest(name):
                problems = result["problems"]
                severities = [SEVERITY_ORDER[item["severity"]] for item in problems]
                self.assertEqual(severities, sorted(severities))
                self.assertEqual(
                    [item["rank"] for item in problems], list(range(1, len(problems) + 1))
                )
                self.assertIn(problems[0]["title"], result["verdict"])
        self.assertEqual(self.results["security"]["problems"][0]["id"], "SEC-DEAUTH-FLOOD")

    def test_same_cause_is_grouped(self) -> None:
        result = self.results["connections"]
        failures = {
            tuple(item["affected"]): item
            for item in result["problems"]
            if item["id"] == "CONN-ATTEMPT-FAILED"
        }
        both = failures[("ba:ba:ba:00:00:04", "ba:ba:ba:00:00:07")]
        self.assertEqual(both["affected_count"], 2)
        self.assertTrue(
            both["title"].startswith("Clients failed to connect at authentication (2 affected)")
        )
        self.assertEqual(len(failures), 5)
        self.assertEqual(
            result["checked"]["connection_attempts"],
            {"connected": 3, "failed": 6, "incomplete": 0},
        )

    def test_restated_findings_are_dropped(self) -> None:
        for name in ("connections", "roaming"):
            ids = {item["id"] for item in self.results[name]["problems"]}
            self.assertIn("CONN-ATTEMPT-FAILED", ids)
            self.assertTrue(
                ids.isdisjoint(
                    {"CONN-AUTH-ASSOC-FAILURE", "SEC-HANDSHAKE-INCOMPLETE", "ROAM-FAILED"}
                )
            )

    def test_next_step_names_the_client(self) -> None:
        for item in self.results["connections"]["problems"]:
            if item["id"] == "CONN-ATTEMPT-FAILED":
                step = item["next_step"]
                self.assertEqual(step["tool"], "diagnose_client_connection")
                self.assertIn(step["arguments"]["client_mac"], item["affected"])

    def test_evidence_matches_wireshark(self) -> None:
        for name in ("connections", "security"):
            for item in self.results[name]["problems"]:
                with self.subTest(name, problem=item["id"]):
                    rows = self.tshark.iter_fields(
                        self.repository.get(name),
                        ["frame.number"],
                        item["evidence"]["display_filter"],
                    )
                    self.assertEqual(sum(1 for _ in rows), item["evidence"]["frame_count"])

    def test_all_clients_at_once_matches_one_at_a_time(self) -> None:
        for name in ("connections", "roaming", "office"):
            together = self.connection.diagnose_all(name)["findings"]
            separate = []
            for mac in {item["subject"] for item in together}:
                separate += self.connection.diagnose(name, mac)["findings"]

            def key(item: dict) -> tuple[str, str]:
                return item["subject"], item["title"]

            self.assertTrue(together)
            self.assertEqual(sorted(together, key=key), sorted(separate, key=key))

    def test_limit(self) -> None:
        result = self.service.diagnose("office", limit=2)
        self.assertEqual((len(result["problems"]), result["truncated"]), (2, True))
        self.assertGreater(result["problem_count"], 2)

    def test_encrypted_data_is_explained(self) -> None:
        self.assertIn("set_decryption_keys makes them readable", str(self.results["roaming"]))
        self.captures.load(str(FIXTURES / "wifi_roaming.pcap"), "wrong key")
        self.captures.set_decryption_keys(
            "wrong key", [{"key_type": "wpa-pwd", "value": "not the passphrase"}]
        )
        limits = str(self.service.diagnose("wrong key")["limits"])
        self.assertIn("The decryption keys did not open it", limits)

    def test_capture_without_wifi_says_so(self) -> None:
        # One Ethernet frame: an ARP request.
        frame = bytes.fromhex("ffffffffffff020000000001080600010800060400010200000000010a000001")
        frame += bytes.fromhex("0000000000000a000002")
        header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
        size = len(frame).to_bytes(4, "little")
        path = self.folder / "wired.pcap"
        path.write_bytes(header + bytes(8) + size + size + frame)
        self.captures.load(str(path), "wired")
        result = self.service.diagnose("wired")
        self.assertIn("no Wi-Fi", result["verdict"])
        self.assertEqual((result["packet_count"], result["problems"]), (1, []))


if __name__ == "__main__":
    unittest.main()
