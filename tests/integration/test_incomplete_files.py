"""Captures with a missing end, damaged parts, shortened packets, or garbled frames.

The files are made from the synthetic captures in tests/fixtures/wifi. What can
be read must be used, what is missing must be said, and nothing may be guessed.
Skipped when TShark is not installed.
"""

from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.analysis_service import AnalysisService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.packet_service import PacketService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.triage_service import TriageService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from tests.integration.test_healthy import FIXTURES, tshark_available

FILE_HEADER = 24
PACKET_HEADER = 16
# A radiotap header that holds only the flags, which say that the checksum was wrong.
BAD_CHECKSUM = struct.pack("<BBHIB", 0, 0, 9, 0x2, 0x40)


def split(name: str) -> tuple[bytes, list[bytes]]:
    """The file header and the packets, each with its own header."""
    content = (FIXTURES / name).read_bytes()
    packets, offset = [], FILE_HEADER
    while offset < len(content):
        size = PACKET_HEADER + struct.unpack_from("<I", content, offset + 8)[0]
        packets.append(content[offset : offset + size])
        offset += size
    return content[:FILE_HEADER], packets


def shortened(packet: bytes, limit: int) -> bytes:
    """As recorded with a snapshot length: the original length is kept in the header."""
    kept = packet[PACKET_HEADER : PACKET_HEADER + limit]
    return packet[:8] + struct.pack("<I", len(kept)) + packet[12:PACKET_HEADER] + kept


def garbled(packet: bytes) -> bytes:
    """The same frame with flipped bits in every address, marked as damaged by the radio."""
    frame = bytearray(packet[PACKET_HEADER:])
    frame = frame[struct.unpack_from("<H", frame, 2)[0] :]
    for position in (9, 15, 21):
        frame[position] ^= 0x24
    content = BAD_CHECKSUM + frame
    return packet[:8] + struct.pack("<II", len(content), len(content)) + content


def block(kind: int, content: bytes) -> bytes:
    """A pcapng block. Both ends carry its length, a multiple of four."""
    content += bytes(-len(content) % 4)
    size = struct.pack("<I", len(content) + 12)
    return struct.pack("<I", kind) + size + content + size


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class IncompleteFileTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.repository = InMemoryCaptureRepository()
        self.tshark = TsharkClient(ProcessRunner(120))
        self.index = SqliteIndexStore(self.tshark, self.folder / "cache", 1 << 30, 86400)
        self.files = CaptureFileSystem()
        parts = (self.repository, self.index, load_thresholds(None))
        self.wifi, self.connection = WifiService(*parts), ConnectionService(*parts)
        self.triage = TriageService(
            self.repository,
            self.index,
            self.wifi,
            self.connection,
            AirtimeService(*parts),
            RoamingService(*parts),
        )
        self.analysis = AnalysisService(self.repository, self.tshark, self.index)

    def load(self, content: bytes, suffix: str = ".pcap") -> None:
        path = self.folder / f"capture{suffix}"
        path.write_bytes(content)
        captures = CaptureService(self.repository, self.files)
        if any(item.capture_id == "x" for item in self.repository.list_all()):
            captures.unload("x")
        captures.load(str(path), "x")

    def count(self, display_filter: str) -> int:
        command = [find_tshark(), "-n", "-r", str(self.folder / "capture.pcap"), "-Y"]
        output = subprocess.run(
            [*command, display_filter, "-T", "fields", "-e", "frame.number"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return len(output.split())

    def test_a_file_that_ends_inside_a_packet(self) -> None:
        header, packets = split("wifi_office.pcap")
        self.load(header + b"".join(packets)[:-20])
        overview = self.analysis.overview("x")
        self.assertEqual(overview["packet_count"], len(packets) - 1)
        for result in (
            overview,
            self.analysis.metadata("x"),
            self.analysis.time_range("x"),
            self.analysis.validate("x"),
        ):
            self.assertIn("ends in the middle of a packet", result["file_problem"])
        self.assertFalse(self.analysis.validate("x")["valid"])
        diagnosis = self.triage.diagnose("x")
        self.assertIn("ends in the middle of a packet", diagnosis["limits"][0])
        self.assertGreater(diagnosis["problem_count"], 0)

        packet_service = PacketService(self.repository, self.tshark, self.index)
        self.assertEqual(
            packet_service.filter("x", "wlan.fc.type_subtype == 8")["packet_count"], 80
        )
        self.assertTrue(packet_service.dissect("x", len(packets) - 1))

    def test_a_file_damaged_in_the_middle(self) -> None:
        header, packets = split("wifi_office.pcap")
        broken = packets[50][:8] + b"\xff" * 8 + packets[50][PACKET_HEADER:]
        self.load(header + b"".join([*packets[:50], broken, *packets[51:]]))
        self.assertEqual(self.triage.diagnose("x")["packet_count"], 50)
        for result in (self.analysis.overview("x"), self.analysis.time_range("x")):
            self.assertIn("damaged", result["file_problem"])
        self.assertIsNotNone(self.analysis.time_range("x")["first_packet"])

    def test_an_intact_file_has_no_problem(self) -> None:
        self.load((FIXTURES / "wifi_office.pcap").read_bytes())
        self.assertIsNone(self.analysis.overview("x")["file_problem"])
        self.assertTrue(self.analysis.validate("x")["valid"])

    def test_security_is_unknown_when_beacons_were_shortened(self) -> None:
        header, packets = split("wifi_office.pcap")
        for limit in (45, 60):  # before and after the bit that says "encrypted"
            with self.subTest(limit=limit):
                self.load(header + b"".join(shortened(packet, limit) for packet in packets))
                networks = self.wifi.networks("x")
                security = {item["bssid"]: item["security"] for item in networks["networks"]}
                protected = {name: security[f"00:11:22:33:44:0{name}"] for name in (1, 3, 4)}
                self.assertEqual(set(protected.values()), {"Unknown (beacons cut short)"})
                # An open network says so in the part that was kept, when that is long enough.
                self.assertEqual(security["00:11:22:33:44:02"] == "Open", limit == 60)
                blamed = {
                    item["subject"]
                    for item in networks["findings"]
                    if item["id"].startswith(("SEC-", "CFG-FT"))
                }
                self.assertLessEqual(blamed, {"00:11:22:33:44:02"})

    def test_frames_damaged_on_the_air_invent_nothing(self) -> None:
        header, packets = split("wifi_office.pcap")
        self.load(header + b"".join(packets))
        clean = self.triage.diagnose("x")

        mixed = [item for packet in packets for item in (packet, garbled(packet))]
        self.load(header + b"".join(mixed))
        noisy = self.triage.diagnose("x")
        self.assertEqual(noisy["packet_count"], 2 * len(packets))
        for name in ("networks", "clients", "connection_attempts"):
            self.assertEqual(noisy["checked"][name], clean["checked"][name])
        self.assertEqual(
            [(item["id"], item["title"]) for item in noisy["problems"]],
            [(item["id"], item["title"]) for item in clean["problems"]],
        )
        self.assertIn(f"{len(packets)} frame(s) were damaged on the air", str(noisy["limits"]))

        findings = [
            *self.wifi.networks("x")["findings"],
            *self.wifi.clients("x")["findings"],
            *self.connection.diagnose_all("x")["findings"],
        ]
        self.assertGreater(len(findings), 5)
        for item in findings:
            with self.subTest(finding=item["id"], subject=item["subject"]):
                evidence = item["evidence"]
                self.assertEqual(self.count(evidence["display_filter"]), evidence["frame_count"])

    def test_packets_without_a_time(self) -> None:
        header, packets = split("wifi_connections.pcap")
        link_type = struct.unpack_from("<I", header, 20)[0]
        blocks = [
            block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
            block(1, struct.pack("<HHI", link_type, 0, 65535)),
        ]
        for packet in packets:  # simple packet blocks
            content = packet[PACKET_HEADER:]
            blocks.append(block(3, struct.pack("<I", len(content)) + content))
        self.load(b"".join(blocks), ".pcapng")
        self.assertEqual(self.triage.diagnose("x")["packet_count"], len(packets))
        self.assertEqual(self.analysis.overview("x")["packet_count"], len(packets))
        self.assertIsNone(self.analysis.time_range("x")["first_packet"])

    def test_frames_out_of_order_keep_the_evidence_exact(self) -> None:
        for name in ("wifi_roaming.pcap", "wifi_connections.pcap"):
            header, packets = split(name)
            self.load(header + b"".join(packets))
            clean = self.triage.diagnose("x")
            out_of_order = [
                packet
                for start in range(0, len(packets), 4)
                for packet in reversed(packets[start : start + 4])
            ]
            self.load(header + b"".join(out_of_order))
            mixed = self.triage.diagnose("x")
            self.assertEqual(
                sorted(item["title"] for item in mixed["problems"]),
                sorted(item["title"] for item in clean["problems"]),
            )
            for item in mixed["problems"]:
                with self.subTest(capture=name, finding=item["id"]):
                    evidence = item["evidence"]
                    self.assertEqual(
                        self.count(evidence["display_filter"]), evidence["frame_count"]
                    )


if __name__ == "__main__":
    unittest.main()
