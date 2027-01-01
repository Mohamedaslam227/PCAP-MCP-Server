"""Copy a few frames of a capture into a small file, without decoding anything.

TShark decodes every frame before the one it is asked for. For frames whose
decoding does not depend on distant earlier traffic, giving TShark a slice that
ends with that frame produces the same result in a fraction of the time.

Blocks are copied byte for byte, so link types, interfaces, comments, and
timestamps stay exactly as captured.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import struct
from typing import BinaryIO

PCAP_MAGICS = {
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xa1\xb2\x3c\x4d": ">",
    b"\xd4\xc3\xb2\xa1": "<",
    b"\x4d\x3c\xb2\xa1": "<",
}
SECTION_HEADER = b"\x0a\x0d\x0d\x0a"
PACKET_BLOCKS = frozenset({2, 3, 6})  # obsolete, simple, and enhanced packet blocks
METADATA_BLOCKS = frozenset({1, 4, 5, 10})  # interface, names, statistics, secrets
MAX_RECORD_BYTES = 64 * 1024 * 1024


def write_slice(source: Path, destination: Path, frame: int, context: int) -> int | None:
    """Write frame 1 and the ``context`` frames up to and including ``frame``.

    Frame 1 is kept because relative times count from it. Returns the frame's
    number inside the slice, or None when the file is not a plain pcap or pcapng
    this function fully understands or does not contain the frame.
    """
    first_kept = max(2, frame - context)
    with source.open("rb") as reader, destination.open("wb") as writer:
        magic = reader.read(4)
        reader.seek(0)
        if magic in PCAP_MAGICS:
            writer.write(reader.read(24))
            records = _pcap_records(reader, PCAP_MAGICS[magic])
        elif magic == SECTION_HEADER:
            records = _pcapng_blocks(reader)
        else:
            return None
        number = kept = 0
        for is_packet, header, remaining in records:
            if is_packet:
                number += 1
                if number != 1 and number < first_kept:
                    reader.seek(remaining, 1)
                    continue
                kept += 1
            body = reader.read(remaining)
            if len(body) != remaining:
                return None
            writer.write(header + body)
            if number == frame:
                return kept
    return None


def _pcap_records(reader: BinaryIO, order: str) -> Iterator[tuple[bool, bytes, int]]:
    while len(header := reader.read(16)) == 16:
        length = struct.unpack(f"{order}I", header[8:12])[0]
        if length > MAX_RECORD_BYTES:
            return
        yield True, header, length


def _pcapng_blocks(reader: BinaryIO) -> Iterator[tuple[bool, bytes, int]]:
    order = "<"
    while len(header := reader.read(8)) == 8:
        if header[:4] == SECTION_HEADER:
            byte_order = reader.read(4)
            if byte_order not in (b"\x1a\x2b\x3c\x4d", b"\x4d\x3c\x2b\x1a"):
                return
            order = ">" if byte_order == b"\x1a\x2b\x3c\x4d" else "<"
            length = struct.unpack(f"{order}I", header[4:8])[0]
            header += byte_order
            is_packet = False
        else:
            kind, length = struct.unpack(f"{order}II", header)
            is_packet = kind in PACKET_BLOCKS
            if not is_packet and kind not in METADATA_BLOCKS:
                return  # Wireshark may count other blocks as frames
        if length % 4 or length < len(header) + 4 or length > MAX_RECORD_BYTES:
            return
        yield is_packet, header, length - len(header)
