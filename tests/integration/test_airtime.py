"""analyze_channel_airtime against a capture with known airtime.

Expected values are documented in tests/fixtures/wifi/README.md. Skipped when
TShark is not installed.
"""

from math import ceil
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"
FAST, SLOW, WIFI6 = (f"ca:ca:ca:00:00:0{number}" for number in (1, 2, 3))
DATA_FRAME_BYTES = 24 + 1400  # 802.11 header and payload; the radiotap header is not on air


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


def without_radiotap(source: Path, destination: Path) -> None:
    """Copy a little-endian pcap, leaving bare 802.11 frames (link type 105)."""
    data = source.read_bytes()
    output = bytearray(data[:20] + struct.pack("<I", 105))
    position = 24
    while position < len(data):
        seconds, fraction, captured, original = struct.unpack_from("<IIII", data, position)
        frame = data[position + 16 : position + 16 + captured]
        header = struct.unpack_from("<H", frame, 2)[0]
        output += struct.pack("<IIII", seconds, fraction, captured - header, original - header)
        output += frame[header:]
        position += 16 + captured
    destination.write_bytes(output)


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class AirtimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cache = TemporaryDirectory()
        cls.addClassCleanup(cache.cleanup)
        cls.repository = InMemoryCaptureRepository()
        cls.tshark = TsharkClient(ProcessRunner(120))
        cls.index = SqliteIndexStore(cls.tshark, Path(cache.name), 1 << 30, 86400)
        cls.service = AirtimeService(cls.repository, cls.index, load_thresholds(None))
        captures = CaptureService(cls.repository, CaptureFileSystem())
        captures.load(str(FIXTURES / "wifi_airtime.pcap"), "air")
        bare = Path(cache.name) / "bare.pcap"
        without_radiotap(FIXTURES / "wifi_airtime.pcap", bare)
        captures.load(str(bare), "bare")
        cls.result = cls.service.analyze("air")
        cls.channels = {item["channel"]: item for item in cls.result["channels"]}

    def test_airtime_matches_the_802_11_formula(self) -> None:
        talkers = {item["mac"]: item for item in self.channels[6]["top_transmitters"]}
        # CCK at 1 Mbps: 192 us long preamble, then 8 us per byte.
        slow_us = 192 + 8 * DATA_FRAME_BYTES
        self.assertAlmostEqual(talkers[SLOW]["airtime_ms"], 100 * slow_us / 1000, delta=5)
        # OFDM at 54 Mbps: 20 us preamble, then 4 us symbols of 216 bits.
        fast_us = 20 + 4 * ceil((16 + 8 * DATA_FRAME_BYTES + 6) / 216)
        self.assertAlmostEqual(talkers[FAST]["airtime_ms"], 200 * fast_us / 1000, delta=2)
        self.assertEqual(talkers[SLOW]["average_data_rate_mbps"], 1.0)
        self.assertEqual(talkers[FAST]["average_data_rate_mbps"], 54.0)
        self.assertEqual(talkers[FAST]["data_bytes"], 200 * DATA_FRAME_BYTES)

    def test_wifi6_airtime_is_estimated_when_tshark_gives_none(self) -> None:
        channel = self.channels[36]
        self.assertEqual(channel["frames_with_estimated_airtime"], 100)
        self.assertEqual(channel["frames_without_airtime"], 0)
        self.assertEqual(self.channels[6]["frames_with_estimated_airtime"], 0)
        talker = next(item for item in channel["top_transmitters"] if item["mac"] == WIFI6)
        # MCS 9 on 20 MHz with one stream and a 0.8 us guard interval is 114.7 Mbps.
        self.assertAlmostEqual(
            talker["airtime_ms"], 100 * DATA_FRAME_BYTES * 8 / 114.7 / 1000, delta=0.1
        )

    def test_findings_resting_on_estimates_are_less_certain(self) -> None:
        strict = {**load_thresholds(None), "high_channel_utilization": 0.001}
        findings = AirtimeService(self.repository, self.index, strict).analyze("air")["findings"]
        confidence = {
            item["subject"]: item["confidence"]
            for item in findings
            if item["id"] == "AIR-HIGH-UTILIZATION"
        }
        self.assertEqual(confidence, {"channel 6": "high", "channel 36": "heuristic"})

    def test_shares_add_up(self) -> None:
        for channel in self.channels.values():
            with self.subTest(channel=channel["channel"]):
                total = sum(channel["airtime_share_percent"].values())
                self.assertAlmostEqual(total, 100, delta=0.5)
                self.assertAlmostEqual(channel["observed_seconds"], 3.0, delta=0.1)

    def test_findings_name_the_cause_and_match_wireshark(self) -> None:
        found = {(item["id"], item["subject"]) for item in self.result["findings"]}
        self.assertEqual(
            found,
            {
                ("AIR-HIGH-UTILIZATION", "channel 6"),
                ("AIR-BEACON-OVERHEAD", "channel 6"),
                ("AIR-RETRY-OVERHEAD", "channel 6"),
                ("AIR-SLOW-CLIENT", SLOW),
            },
        )
        for finding in self.result["findings"]:
            with self.subTest(finding["id"]):
                evidence = finding["evidence"]
                rows = self.tshark.iter_fields(
                    self.repository.get("air"), ["frame.number"], evidence["display_filter"]
                )
                self.assertEqual(sum(1 for _ in rows), evidence["frame_count"])

    def test_thresholds_and_limit_apply(self) -> None:
        relaxed = {
            **load_thresholds(None),
            "high_channel_utilization": 0.99,
            "high_beacon_airtime": 0.99,
            "high_retry_airtime": 0.99,
            "slow_client_ratio": 1000,
        }
        result = AirtimeService(self.repository, self.index, relaxed).analyze("air", limit=1)
        self.assertEqual(result["findings"], [])
        busiest = result["channels"][0]
        self.assertEqual(len(busiest["top_transmitters"]), 1)
        self.assertEqual(busiest["transmitter_count"], 16)
        self.assertTrue(busiest["truncated"])

    def test_an_idle_channel_has_no_slow_client_or_retry_finding(self) -> None:
        CaptureService(self.repository, CaptureFileSystem()).load(
            str(FIXTURES / "wifi_office.pcap"), "idle"
        )
        strict = {**load_thresholds(None), "high_retry_airtime": 0.01, "slow_client_ratio": 1}
        result = AirtimeService(self.repository, self.index, strict).analyze("idle")
        self.assertGreater(result["channels"][0]["airtime_share_percent"]["data_retries"], 1)
        self.assertEqual(result["findings"], [])

    def test_capture_without_radio_information_has_no_airtime(self) -> None:
        result = self.service.analyze("bare")
        self.assertFalse(result["airtime_available"])
        self.assertEqual((result["channels"], result["findings"]), ([], []))


if __name__ == "__main__":
    unittest.main()
