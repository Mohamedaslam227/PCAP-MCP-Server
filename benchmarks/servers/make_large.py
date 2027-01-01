"""Build the two large captures the speed test uses, the same bytes every time.

    python benchmarks/servers/make_large.py OUTPUT_FOLDER OFFICE_CAPTURE [--frames 75000]

``large_wifi.pcap`` is the capture run.py times. ``large_ip.pcap`` repeats
pcapwhy's ``office_noise_web.pcap``, giving each copy its own client address.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from scapy.all import IP, Ether, rdpcap, wrpcap  # type: ignore[import-untyped]

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from run import build_capture

CLIENTS = ("192.168.1.2", "10.0.0.5")


def build_ip(source: Path, output: Path, frames: int) -> int:
    packets = rdpcap(str(source))
    start, span = packets[0].time, packets[-1].time - packets[0].time + 1
    written = copy = 0
    output.unlink(missing_ok=True)
    while written < frames:
        batch = []
        for packet in packets:
            new = Ether(bytes(packet))
            if IP in new:
                for side in ("src", "dst"):
                    if getattr(new[IP], side) in CLIENTS:
                        host = getattr(new[IP], side).rsplit(".", 2)[0]
                        setattr(new[IP], side, f"{host}.{100 + copy // 200}.{2 + copy % 200}")
                del new[IP].chksum
                if new[IP].payload and hasattr(new[IP].payload, "chksum"):
                    del new[IP].payload.chksum
            new.time = packet.time - start + packets[0].time + copy * span
            batch.append(new)
        wrpcap(str(output), batch, append=copy > 0)
        written += len(batch)
        copy += 1
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("office", type=Path)
    parser.add_argument("--frames", type=int, default=75_000)
    options = parser.parse_args()
    print("large_wifi.pcap", build_capture(options.output / "large_wifi.pcap", options.frames))
    print(
        "large_ip.pcap", build_ip(options.office, options.output / "large_ip.pcap", options.frames)
    )


if __name__ == "__main__":
    main()
