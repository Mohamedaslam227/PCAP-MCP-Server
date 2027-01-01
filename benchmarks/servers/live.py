"""Can a server capture live traffic? Tested on a private Docker network.

    python live.py WORK_FOLDER [--json FILE]

Another container sends 50 marked UDP packets a second (port 5555). The server is
asked to capture for 5 seconds. It passes when its answer shows the marked
packets. The network has no way out, and the servers never see the real one.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any

from client import Server, ServerError
from sweep import SERVERS

NETWORK = "pcap-bench-live"
MARK = "5555"
# The port, the sender's address, or (when only files are listed) a file that is not empty.
SEEN = re.compile(rf'{MARK}|10\.213\.77\.2\b|"size": [1-9]\d{{3}}')
SECONDS = 5
SENDER = f"""
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.connect(("10.213.77.255", {MARK}))
while True:
    s.send(b"pcap-bench"); time.sleep(0.02)
"""
FILE = "/tmp/live.pcap"  # noqa: S108 - inside the container
# The calls an assistant needs, in order. {ID} is taken from the previous answer.
CALLS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    "wireshark-mcp": [
        (
            "wireshark_capture",
            {"interface": "eth0", "output_file": FILE, "duration_seconds": SECONDS},
        ),
        ("wireshark_get_packet_list", {"pcap_file": FILE, "limit": 20}),
    ],
    "wiremcp": [("capture_packets", {"interface": "eth0", "duration": SECONDS})],
    "agupta-wireshark": [
        ("quick_capture", {"interface": "eth0", "duration": SECONDS, "packet_limit": 1000}),
        ("analyze_traffic", {}),
    ],
    "awslabs-pcap-analyzer": [
        ("start_packet_capture", {"interface": "eth0", "duration": SECONDS}),
        ("(wait)", {}),
        ("list_captured_files", {}),
    ],
    "jayimu-wireshark": [
        ("capture_live", {"interface": "eth0", "duration": SECONDS, "max_packets": 1000})
    ],
    "mcp-wireshark": [
        ("live_capture", {"interface": "eth0", "duration": SECONDS, "packet_count": 1000})
    ],
    "joas-wireshark": [
        ("live_capture", {"interface": "eth0", "duration": SECONDS, "max_packets": 1000})
    ],
    "mixelpixx-wireshark": [
        ("capture_live_packets", {"interface": "eth0", "count": 100, "timeout": SECONDS})
    ],
    "magbum-wireshark": [
        ("capture_packets", {"interface": "eth0", "seconds": SECONDS, "output_path": FILE}),
        ("list_packets", {"file": FILE, "limit": 20}),
    ],
    "sharkmcp-ts": [
        ("start_capture_session", {"interface": "eth0", "timeout": SECONDS, "sessionName": "s"}),
        ("(wait)", {}),
        ("stop_capture_session", {"sessionId": "s"}),
    ],
}


def docker(*command: str) -> None:
    subprocess.run(["docker", *command], check=True, capture_output=True)


def try_one(name: str, work: Path) -> dict[str, Any]:
    options = ["--network", NETWORK, "--user", "0", "--cap-drop", "ALL"]
    for capability in ("NET_RAW", "NET_ADMIN", "DAC_OVERRIDE", "SETUID", "SETGID"):
        options += ["--cap-add", capability]
    options += ["--workdir", "/tmp"]  # some write the recording where they start
    environment = {**SERVERS[name].get("environment", {}), "HOME": "/tmp"}  # noqa: S108
    if "WIRESHARK_MCP_ALLOWED_DIRS" in environment:
        environment["WIRESHARK_MCP_ALLOWED_DIRS"] = "/tmp"  # noqa: S108
    steps = []
    try:
        with Server(name, work / "captures", environment=environment, docker_options=options) as it:
            it.initialize()
            start = time.perf_counter()
            seen = False
            for tool, arguments in CALLS[name]:
                if tool == "(wait)":
                    time.sleep(SECONDS + 1)
                    continue
                text, _, failed = it.call(tool, arguments, 60)
                seen = seen or bool(SEEN.search(" ".join(text.split())))
                steps.append([tool, failed, " ".join(text.split())[:200]])
            return {
                "works": seen,
                "seconds": round(time.perf_counter() - start, 1),
                "steps": steps,
            }
    except ServerError as error:
        return {"works": False, "error": str(error)[:300], "steps": steps}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--json", type=Path)
    options = parser.parse_args()
    docker("network", "create", "--internal", "--subnet", "10.213.77.0/24", NETWORK)
    results = {}
    try:
        docker(
            *("run", "-d", "--rm", "--name", "pcap-bench-sender", "--network", NETWORK),
            *("pcap-bench/base", "python3", "-c", SENDER),
        )
        for name in CALLS:
            results[name] = try_one(name, options.work)
            print(f"{name:24}{json.dumps(results[name])}", flush=True)
    finally:
        subprocess.run(
            ["docker", "rm", "-f", "pcap-bench-sender"], capture_output=True, check=False
        )
        subprocess.run(["docker", "network", "rm", NETWORK], capture_output=True, check=False)
    if options.json:
        options.json.write_text(json.dumps(results, indent=1) + "\n", "utf-8")


if __name__ == "__main__":
    main()
