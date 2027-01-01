"""Measure PcapIQ the way an AI assistant uses it: through MCP, over stdio.

    python benchmarks/run.py                     # everything, 75,000 frames
    python benchmarks/run.py --skip-public       # no downloads
    python benchmarks/run.py --frames 300000 --repeats 5
    python benchmarks/run.py --only speed --command uvx --from pcapiq==0.2.0 pcapiq

Three questions: are the answers right, how long do they take, and how much of
the assistant's context do they use? The comparison is TShark itself, run once
per question, which is how a server without an index works. Results are printed
as Markdown; ``--json FILE`` also saves them.
"""

from __future__ import annotations

import argparse
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any
import urllib.request

import anyio
from expected import PUBLIC, PUBLIC_SOURCE, SYNTHETIC
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from pcapiq.adapters.tshark.executable import find_tshark

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "wifi"
Call = Callable[..., Awaitable[tuple[dict[str, Any], float, int]]]


# ---------------------------------------------------------------- talking to the server
async def with_server(
    command: list[str], folder: Path, body: Callable[[Call, set[str]], Awaitable[None]]
) -> None:
    environment = {"PCAPIQ_CACHE_DIR": str(folder / "cache"), "PCAPIQ_TOOLSETS": "all"}
    if "TSHARK_PATH" in os.environ:
        environment["TSHARK_PATH"] = os.environ["TSHARK_PATH"]
    parameters = StdioServerParameters(command=command[0], args=command[1:], env=environment)
    with open(os.devnull, "w") as errors:
        async with (
            stdio_client(parameters, errlog=errors) as streams,
            ClientSession(*streams) as session,
        ):
            await session.initialize()

            async def call(tool: str, **arguments: Any) -> tuple[dict[str, Any], float, int]:
                """Return the tool's data, the seconds it took, and the size of its answer."""
                start = time.perf_counter()
                result = await session.call_tool(tool, arguments)
                seconds = time.perf_counter() - start
                text = result.content[0].text  # type: ignore[union-attr]
                if result.is_error:
                    raise RuntimeError(f"{tool}: {text}")
                answer = json.loads(text)
                return answer["data"], seconds, len(text.encode())

            tools = (await session.list_tools()).tools
            await body(call, {tool.name for tool in tools})


def tshark(tshark_path: str, capture: Path, *arguments: str) -> tuple[bytes, float]:
    start = time.perf_counter()
    done = subprocess.run(
        [tshark_path, "-n", "-r", str(capture), *arguments], capture_output=True, check=True
    )
    return done.stdout, time.perf_counter() - start


# ------------------------------------------------------------------------- accuracy
WIFI_TOOLS = ("get_wifi_networks", "get_wifi_clients", "analyze_channel_airtime", "analyze_roaming")
# diagnose_capture leaves these out when CONN-ATTEMPT-FAILED already covers the same frames.
RESTATED = {"CONN-AUTH-ASSOC-FAILURE", "SEC-HANDSHAKE-INCOMPLETE", "ROAM-FAILED"}


async def all_findings(call: Call, capture_id: str) -> list[dict[str, Any]]:
    """Every finding of every Wi-Fi tool, as an assistant could collect them."""
    findings = []
    clients: list[str] = []
    for tool in WIFI_TOOLS:
        data, _, _ = await call(tool, capture_id=capture_id)
        findings += data["findings"]
        if tool == "get_wifi_clients":
            clients = [item["mac"] for item in data["clients"]]
    for mac in clients:
        data, _, _ = await call("diagnose_client_connection", capture_id=capture_id, client_mac=mac)
        findings += data["findings"]
    return findings


def check_evidence(
    tshark_path: str, capture: Path, findings: list[dict[str, Any]]
) -> tuple[int, int]:
    """How many findings' display filters match exactly the frames they claim."""

    def exact(finding: dict[str, Any]) -> bool:
        evidence = finding["evidence"]
        select = ("-Y", evidence["display_filter"], "-T", "fields", "-e", "frame.number")
        output, _ = tshark(tshark_path, capture, *select)
        frames = [int(line) for line in output.split()]
        examples = evidence["example_frames"]
        return len(frames) == evidence["frame_count"] and frames[: len(examples)] == examples

    with ThreadPoolExecutor(4) as pool:
        return sum(pool.map(exact, findings)), len(findings)


async def measure_synthetic(call: Call, tshark_path: str) -> list[dict[str, Any]]:
    rows = []
    for name, expected in SYNTHETIC.items():
        await call("load_capture", file_path=str(FIXTURES / name), capture_id=name)
        findings = await all_findings(call, name)
        reported = {
            (item["id"], item["subject"])
            for item in findings
            if item["severity"] != "info" and item["id"] not in RESTATED
        }
        exact, total = check_evidence(tshark_path, FIXTURES / name, findings)
        rows.append(
            {
                "capture": name,
                "problems": len(expected),
                "found": len(expected & reported),
                "missed": sorted(map(list, expected - reported)),
                "false_alarms": sorted(map(list, reported - expected)),
                "evidence_exact": exact,
                "evidence_total": total,
            }
        )
    return rows


def download(folder: Path, name: str, sha256: str) -> Path:
    with urllib.request.urlopen(PUBLIC_SOURCE + name, timeout=60) as response:  # noqa: S310
        data = response.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(f"{name}: the download does not match the expected checksum")
    path = folder / name.removesuffix(".gz")
    path.write_bytes(gzip.decompress(data))
    return path


async def measure_public(call: Call, tshark_path: str, folder: Path) -> list[dict[str, Any]]:
    rows = []
    for name, expected in PUBLIC.items():
        path = download(folder, name, str(expected["sha256"]))
        await call("load_capture", file_path=str(path), capture_id=name)
        networks, _, _ = await call("get_wifi_networks", capture_id=name)
        triage, _, _ = await call("diagnose_capture", capture_id=name)
        attempts = triage["checked"]["connection_attempts"]
        first = networks["networks"][0] if networks["networks"] else {}
        checks = {
            "security": first.get("security") == expected["security"],
            "management_frame_protection": first.get("management_frame_protection")
            == expected["management_frame_protection"],
            "successful_connections": attempts["connected"] == expected["successful_connections"],
            "no_failed_connections": attempts["failed"] + attempts["incomplete"] == 0,
            "roams": triage["checked"]["roams"] == expected["roams"],
            "no_false_alarms": all(item["severity"] == "info" for item in triage["problems"]),
        }
        exact, total = check_evidence(tshark_path, path, await all_findings(call, name))
        rows.append(
            {
                "capture": name.removesuffix(".gz"),
                "checks": len(checks),
                "correct": sum(checks.values()),
                "wrong": [check for check, right in checks.items() if not right],
                "evidence_exact": exact,
                "evidence_total": total,
            }
        )
    return rows


# ---------------------------------------------------------------------------- speed
def build_capture(path: Path, frames: int, groups: int = 100) -> int:
    """Repeat the office capture, giving each copy its own clients. Same bytes every time."""
    data = (FIXTURES / "wifi_office.pcap").read_bytes()
    unit = 10**9 if struct.unpack_from("<I", data)[0] == 0xA1B23C4D else 10**6
    packets, position = [], 24
    while position < len(data):
        seconds, fraction, captured, _ = struct.unpack_from("<IIII", data, position)
        frame = data[position + 16 : position + 16 + captured]
        packets.append((seconds * unit + fraction, frame))
        position += 16 + captured
    span = packets[-1][0] - packets[0][0] + unit // 1000
    written = copy = 0
    with path.open("wb") as file:
        file.write(data[:24])
        while written < frames:
            group = copy % groups
            clients = bytes([0xAA, 0xAA, 0xAA, group >> 8, group & 255])
            for moment, frame in packets:
                body = frame.replace(b"\xaa\xaa\xaa\x00\x00", clients)
                at = moment + copy * span
                file.write(struct.pack("<IIII", at // unit, at % unit, len(body), len(body)) + body)
                written += 1
            copy += 1
    return written


def questions(frames: int, start: float, end: float) -> list[dict[str, Any]]:
    """Each question as a tool call and as the TShark command that reads the same data."""
    client = "aa:aa:aa:00:32:03"
    middle = (start + end) / 2
    late = frames - 100
    management = "wlan.fc.type_subtype <= 3 || wlan.fc.type_subtype in {10, 11, 12}"
    fields = [
        *("-T", "fields", "-e", "frame.number", "-e", "frame.time_epoch", "-e", "wlan.bssid"),
        *("-e", "wlan.ta", "-e", "wlan.ra", "-e", "wlan.ssid", "-e", "wlan_radio.signal_dbm"),
        *("-e", "wlan.fc.retry", "-e", "_ws.col.info"),
    ]
    return [
        {
            "question": "What is wrong with the Wi-Fi?",
            "tool": "diagnose_capture",
            "arguments": {},
            "tshark": ["-Y", f"{management} || eapol || wlan.fc.type_subtype == 8", *fields],
        },
        {
            "question": "Which networks are there, and how secure are they?",
            "tool": "get_wifi_networks",
            "arguments": {},
            "tshark": ["-Y", "wlan.fc.type_subtype in {5, 8}", *fields],
        },
        {
            "question": "Why can't this client connect?",
            "tool": "diagnose_client_connection",
            "arguments": {"client_mac": client},
            "tshark": ["-Y", f"wlan.addr == {client} && ({management} || eapol || dhcp)", *fields],
        },
        {
            "question": "Who uses the airtime?",
            "tool": "analyze_channel_airtime",
            "arguments": {},
            "tshark": [*fields, "-e", "wlan_radio.duration"],
        },
        {
            "question": "Show 20 packets near the end",
            "tool": "get_packets_between_frames",
            "arguments": {"start_frame": late, "end_frame": late + 19},
            "tshark": ["-Y", f"frame.number >= {late} && frame.number <= {late + 19}", *fields],
        },
        {
            "question": "Show one second from the middle",
            "tool": "get_packets_by_time_range",
            "arguments": {"start_time": middle, "end_time": middle + 1},
            "tshark": [
                "-Y",
                f"frame.time_epoch >= {middle} && frame.time_epoch <= {middle + 1}",
                *fields,
            ],
        },
        {
            "question": "Show one client's packets",
            "tool": "get_client_packets",
            "arguments": {"client_mac": client},
            "tshark": ["-Y", f"wlan.addr == {client}", *fields],
        },
    ]


async def measure_speed(
    call: Call, tools: set[str], tshark_path: str, folder: Path, frames: int, repeats: int
) -> dict[str, Any]:
    path = folder / "speed.pcap"
    count = build_capture(path, frames)
    tshark(tshark_path, path, "-c", "1")
    path.read_bytes()  # so neither side pays for reading the file from disk the first time
    await call("load_capture", file_path=str(path), capture_id="speed")
    first, index_seconds, _ = await call("get_capture_overview", capture_id="speed")
    rows = []
    for item in questions(count, first["start_time_epoch"], first["end_time_epoch"]):
        if item["tool"] not in tools:  # an older version
            rows.append({"question": item["question"], "tool": item["tool"], "available": False})
            continue
        answers = [
            await call(item["tool"], capture_id="speed", **item["arguments"])
            for _ in range(repeats)
        ]
        runs = [tshark(tshark_path, path, *item["tshark"]) for _ in range(repeats)]
        rows.append(
            {
                "question": item["question"],
                "tool": item["tool"],
                "pcapiq_seconds": round(statistics.median(run[1] for run in answers), 3),
                "tshark_seconds": round(statistics.median(run[1] for run in runs), 3),
                "pcapiq_bytes": answers[0][2],
                "tshark_bytes": len(runs[0][0]),
            }
        )
    return {
        "frames": count,
        "capture_megabytes": round(path.stat().st_size / 1e6, 1),
        "index_seconds": round(index_seconds, 1),
        "repeats": repeats,
        "questions": rows,
    }


# --------------------------------------------------------------------------- report
def table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def size(count: int) -> str:
    return f"{count / 1e6:.1f} MB" if count >= 1e6 else f"{count / 1e3:.1f} kB"


def report(results: dict[str, Any]) -> str:
    machine = results["environment"]
    parts = [
        f"{machine['system']}, {machine['processor_count']} logical processors, "
        f"Python {machine['python']}, {machine['tshark']}"
    ]
    if "synthetic" in results:
        rows = results["synthetic"]
        parts.append(
            "### Problems found in captures with known problems\n\n"
            + table(
                ["Capture", "Problems", "Found", "False alarms", "Evidence exact"],
                [
                    [
                        f"`{row['capture']}`",
                        row["problems"],
                        row["found"],
                        len(row["false_alarms"]),
                        f"{row['evidence_exact']} of {row['evidence_total']}",
                    ]
                    for row in rows
                ],
            )
        )
    if "public" in results:
        parts.append(
            "### Facts checked in Wireshark's own test captures\n\n"
            + table(
                ["Capture", "Facts checked", "Correct", "Evidence exact"],
                [
                    [
                        f"`{row['capture']}`",
                        row["checks"],
                        row["correct"],
                        f"{row['evidence_exact']} of {row['evidence_total']}",
                    ]
                    for row in results["public"]
                ],
            )
        )
    if "speed" in results:
        speed = results["speed"]
        parts.append(
            f"### Speed and answer size, {speed['frames']:,} frames\n\n"
            f"Index built once in {speed['index_seconds']} s; median of {speed['repeats']} runs.\n\n"
            + table(
                ["Question", "PcapIQ", "TShark", "PcapIQ answer", "TShark output"],
                [
                    [row["question"], "not available", "", "", ""]
                    if not row.get("available", True)
                    else [
                        row["question"],
                        f"{row['pcapiq_seconds']:.2f} s",
                        f"{row['tshark_seconds']:.2f} s",
                        size(row["pcapiq_bytes"]),
                        size(row["tshark_bytes"]),
                    ]
                    for row in speed["questions"]
                ],
            )
        )
    return "\n\n".join(parts)


async def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark PcapIQ through MCP.")
    parser.add_argument("--frames", type=int, default=75_000, help="size of the speed capture")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--only", choices=("accuracy", "speed"))
    parser.add_argument("--skip-public", action="store_true", help="do not download captures")
    parser.add_argument("--json", type=Path, help="also save the results here")
    parser.add_argument(
        "--command",
        nargs=argparse.REMAINDER,
        default=[sys.executable, "-m", "pcapiq"],
        help="server to start, for example another PcapIQ version (must come last)",
    )
    options = parser.parse_args()

    tshark_path = str(find_tshark())
    version = subprocess.run([tshark_path, "-v"], capture_output=True, text=True, check=True)
    results: dict[str, Any] = {
        "environment": {
            "system": f"{platform.system()} {platform.release()}",
            "processor_count": os.cpu_count(),
            "python": platform.python_version(),
            "tshark": version.stdout.splitlines()[0].split(" (v")[0].rstrip("."),
        }
    }
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        folder = Path(name)

        async def body(call: Call, tools: set[str]) -> None:
            if options.only != "speed":
                results["synthetic"] = await measure_synthetic(call, tshark_path)
                if not options.skip_public:
                    results["public"] = await measure_public(call, tshark_path, folder)
            if options.only != "accuracy":
                results["speed"] = await measure_speed(
                    call, tools, tshark_path, folder, options.frames, options.repeats
                )

        await with_server(options.command, folder, body)
    print(report(results))
    if options.json:
        options.json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    wrong = [
        row
        for row in (*results.get("synthetic", ()), *results.get("public", ()))
        if row.get("missed")
        or row.get("false_alarms")
        or row.get("wrong")
        or row["evidence_exact"] != row["evidence_total"]
    ]
    for row in wrong:
        print(f"not fully correct: {json.dumps(row)}", file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(anyio.run(main))
