"""Slicing copies the right frames, and refuses files it does not fully understand."""

from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.tshark.capture_slice import write_slice


def pcap(order: str, count: int) -> bytes:
    header = struct.pack(f"{order}IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    return header + b"".join(record(order, number) for number in range(1, count + 1))


def record(order: str, number: int) -> bytes:
    body = bytes([number]) * number
    return struct.pack(f"{order}IIII", number, 0, len(body), len(body)) + body


def block(order: str, kind: int, body: bytes) -> bytes:
    length = struct.pack(f"{order}I", len(body) + 12)
    return struct.pack(f"{order}I", kind) + length + body + length


def section(order: str) -> bytes:
    return block(order, 0x0A0D0D0A, struct.pack(f"{order}IHHq", 0x1A2B3C4D, 1, 0, -1))


def packet(order: str, number: int) -> bytes:
    return block(order, 6, struct.pack(f"{order}IIIII", 0, 0, number, 4, 4) + bytes([number]) * 4)


class CaptureSliceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.source = Path(directory.name) / "source"
        self.slice = Path(directory.name) / "slice"

    def cut(self, data: bytes, frame: int, context: int = 2) -> int | None:
        self.source.write_bytes(data)
        return write_slice(self.source, self.slice, frame, context)

    def test_pcap_keeps_first_frame_and_context(self) -> None:
        for order in "<>":
            with self.subTest(order):
                self.assertEqual(self.cut(pcap(order, 20), 10), 4)
                expected = pcap(order, 0) + b"".join(record(order, n) for n in (1, 8, 9, 10))
                self.assertEqual(self.slice.read_bytes(), expected)

    def test_pcapng_keeps_interfaces_and_names(self) -> None:
        for order in "<>":
            with self.subTest(order):
                interface = block(order, 1, struct.pack(f"{order}HHI", 127, 0, 0))
                names = block(order, 4, bytes(4))
                data = (
                    section(order)
                    + interface
                    + b"".join(packet(order, n) for n in range(1, 6))
                    + interface
                    + names
                    + b"".join(packet(order, n) for n in range(6, 12))
                )
                self.assertEqual(self.cut(data, 10), 4)
                expected = section(order) + interface + packet(order, 1) + interface + names
                expected += b"".join(packet(order, n) for n in (8, 9, 10))
                self.assertEqual(self.slice.read_bytes(), expected)

    def test_refuses_what_it_cannot_slice_exactly(self) -> None:
        unknown_block = section("<") + block("<", 0x0BAD, bytes(4)) + packet("<", 1)
        cases = {
            "not a capture": b"hello world, not a capture",
            "frame past the end": pcap("<", 5),
            "file cut short": pcap("<", 10)[:-3],
            "block Wireshark may count as a frame": unknown_block,
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertIsNone(self.cut(data, 1 if "block" in name else 10))


if __name__ == "__main__":
    unittest.main()
