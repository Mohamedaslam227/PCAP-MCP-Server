"""Record this computer's own traffic for a short time while causing known problems.

    python benchmarks/servers/record_live.py OUTPUT.pcapng --interface Wi-Fi

The capture holds real traffic, so keep it private: it names the sites this
computer talked to. Promiscuous mode is off, so other devices' traffic is not
asked for. The problems are harmless and only involve reserved names and
addresses (RFC 2606 and RFC 5737) and public test pages.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request

MISSING_NAMES = ["pcap-bench-one.invalid", "pcap-bench-two.invalid", "pcap-bench-three.invalid"]
SILENT_ADDRESS = "192.0.2.80"  # reserved for documentation: nothing answers
PAGES = [
    "http://example.com/",
    "http://example.com/pcap-bench-missing",
    "https://www.wikipedia.org/",
]


def look_up(name: str) -> str:
    try:
        return f"{name}: {socket.gethostbyname(name)}"
    except OSError as error:
        return f"{name}: {error}"


def connect(port: int) -> str:
    try:
        socket.create_connection((SILENT_ADDRESS, port), timeout=12).close()
        return f"{SILENT_ADDRESS}:{port}: connected"
    except OSError as error:
        return f"{SILENT_ADDRESS}:{port}: {error}"


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "pcap-bench"})
    try:
        with urllib.request.urlopen(request, timeout=12) as response:  # noqa: S310
            return f"{url}: {response.status}, {len(response.read())} bytes"
    except urllib.error.HTTPError as error:
        return f"{url}: {error.code}"
    except OSError as error:
        return f"{url}: {error}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Record a short real capture with known problems.")
    parser.add_argument("output", type=Path)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--seconds", type=int, default=40)
    options = parser.parse_args()
    dumpcap = shutil.which("dumpcap") or r"C:\Program Files\Wireshark\dumpcap.exe"
    recorder = subprocess.Popen(
        [dumpcap, "-p", "-q", "-i", options.interface]
        + ["-a", f"duration:{options.seconds}", "-w", str(options.output)],
        stderr=subprocess.PIPE,
    )
    assert recorder.stderr
    for line in recorder.stderr:  # starting can take several seconds
        if line.startswith(b"File:"):
            break
    else:
        raise SystemExit("the recording did not start")
    time.sleep(1)
    with ThreadPoolExecutor(8) as pool:
        jobs = [pool.submit(look_up, name) for name in MISSING_NAMES]
        jobs += [pool.submit(connect, port) for port in (443, 8443)]
        jobs += [pool.submit(fetch, url) for url in PAGES]
        print(json.dumps([job.result() for job in jobs], indent=2))
    recorder.communicate(timeout=options.seconds + 30)


if __name__ == "__main__":
    main()
