"""Time the same three questions on large captures, one server at a time.

    python speed.py WORK_FOLDER CAPTURE=FILTER ... [--json FILE]

overview   what is in this capture?
problems   the server's own general check for problems
filter     the first packets that match a Wireshark display filter

"first" includes opening the capture, and an index if the server builds one.
"again" is the median of the repeats, when a cache or an index can help. For the
filter question, the answer must contain the number of the first matching packet.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import statistics
import subprocess
import time
from typing import Any

from client import Server, ServerError
from sweep import SERVERS

QUESTIONS = ("overview", "problems", "filter")


def fill(arguments: dict[str, Any], target: str, packet_filter: str) -> dict[str, Any]:
    def one(value: Any) -> Any:
        if isinstance(value, str):
            return value.replace("{capture}", target).replace("{filter}", packet_filter)
        return value

    return {key: one(value) for key, value in arguments.items()}


def first_match(work: Path, capture: str, packet_filter: str) -> str:
    command = ["tshark", "-n", "-r", str(work / "captures" / capture), "-Y", packet_filter]
    command += ["-T", "fields", "-e", "frame.number"]
    found = subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()
    return found[0]


def measure(
    name: str, work: Path, capture: str, packet_filter: str, match: str, repeats: int, limit: float
) -> dict[str, Any]:
    """A fresh server per question, so no question profits from an earlier one."""
    row: dict[str, Any] = {}
    for question in QUESTIONS:
        entry = SERVERS[name]["speed"][question]
        if entry is None:
            continue
        tool, template = entry
        try:
            with Server(
                name, work / "captures", environment=SERVERS[name].get("environment")
            ) as it:
                it.initialize()
                it.tools()
                start = time.perf_counter()
                target = f"/captures/{capture}"
                if "open" in SERVERS[name]:
                    opener, argument = SERVERS[name]["open"]
                    text, _, failed = it.call(opener, {argument: target}, limit)
                    if failed:
                        raise ServerError(text[:200])
                    found = re.search(r'"?(?:capture_id|alias)"?\s*[:=]\s*"?([\w.-]+)', text)
                    target = found[1] if found else Path(capture).stem
                arguments = fill(template, target, packet_filter)
                text, _, failed = it.call(tool, arguments, limit)
                first = time.perf_counter() - start
                if failed or re.match(r"\s*Error\b", text):
                    raise ServerError(" ".join(text.split())[:200])
                again = [it.call(tool, arguments, limit)[1] for _ in range(repeats)]
            row[question] = {
                "first": round(first, 2),
                "again": round(statistics.median(again), 3),
                "bytes": len(text.encode()),
            }
            if question == "filter":
                row[question]["right"] = bool(re.search(rf"(?<!\d){match}(?!\d)", text))
        except ServerError as error:
            row[question] = {"error": str(error)}
    return row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("captures", nargs="+", metavar="CAPTURE=FILTER")
    parser.add_argument("--servers", nargs="+", default=list(SERVERS))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--json", type=Path)
    options = parser.parse_args()
    results: dict[str, Any] = {}
    for pair in options.captures:
        capture, packet_filter = pair.split("=", 1)
        match = first_match(options.work, capture, packet_filter)
        print(f"{capture}: first match is packet {match}", flush=True)
        for name in options.servers:
            row = measure(
                name, options.work, capture, packet_filter, match, options.repeats, options.timeout
            )
            results.setdefault(capture, {})[name] = row
            print(f"  {name:24}{json.dumps(row)}", flush=True)
            if options.json:
                options.json.write_text(json.dumps(results, indent=1) + "\n", "utf-8")


if __name__ == "__main__":
    main()
