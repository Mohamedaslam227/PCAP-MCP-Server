"""Score the saved answers: which planted problems did each server explain?

    python score.py WORK_FOLDER [--json FILE] [--show SERVER] [--evidence FILE]

diagnosed   an analysis tool names the cause within 300 characters of the
            affected device or name, or anywhere in the same short report
listed      both can be read in a list of packets, which still has to be interpreted
mentioned   the cause appears, but not next to who is affected

Only the first 100,000 characters of an answer count. That is about 25,000
tokens, which is where Claude Code cuts a tool's answer by default.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import statistics
from typing import Any

from problems import GROUPS, TELLING_NAMES, Problem

HERE = Path(__file__).resolve().parent
LIMIT = 100_000
NEAR = 300
SHORT = 4000  # a report this short is read as one piece
# These describe Wireshark itself (its preferences and statistics menus), not the capture.
NOT_ABOUT_CAPTURE = {"server_info", "protocol_stats"}
VERDICTS = ("diagnosed", "listed", "mentioned", "missed")
# Tools whose answer is one line or block per packet.
PACKET_LIST = re.compile(
    r"packet_timeline|list_packets|packet_list|read_packets|packet_details|read_pcap"
    r"|^analyze_pcap(_file)?$|^analyze_protocols$|flow_graph|sequence_diagram|^filter$"
)


def spans(pattern: str, text: str) -> list[tuple[int, int]]:
    return [match.span() for match in re.finditer(pattern, text, re.I)]


def judge(problem: Problem, texts: list[tuple[str, str]]) -> tuple[str, str]:
    """The best verdict any answer earns, and the piece of that answer that decided it."""
    verdict, evidence = "missed", ""
    for tool, text in texts:
        whole = re.search(problem.alone if problem.about else problem.cause, text, re.I)
        if whole:
            piece = " ".join(text[max(0, whole.start() - 60) : whole.end() + 60].split())
            if not PACKET_LIST.search(tool):
                return "diagnosed", f"{tool}: {piece}"
            verdict, evidence = "listed", f"{tool}: {piece}"
        causes = spans(problem.cause, text) if problem.about else []
        if not causes:
            continue
        about = spans(problem.about, text)
        near = NEAR if PACKET_LIST.search(tool) or len(text) > SHORT else SHORT
        for start, end in causes:
            for first, last in about:
                if first - end <= near and start - last <= near:
                    piece = text[max(0, min(start, first) - 20) : max(end, last) + 20]
                    piece = f"{tool}: {' '.join(piece.split())}"
                    if not PACKET_LIST.search(tool):
                        return "diagnosed", piece
                    if verdict != "listed":
                        verdict, evidence = "listed", piece
        if verdict == "missed":
            start, end = causes[0]
            piece = " ".join(text[max(0, start - 60) : end + 60].split())
            verdict, evidence = "mentioned", f"{tool}: {piece}"
    return verdict, evidence


def failed(answer: dict[str, Any]) -> bool:
    """Some servers report a failure as a normal answer that starts with "Error".

    "Errors (73)" is different: that is a heading in Wireshark's expert information.
    """
    return answer["error"] or bool(re.match(r"\s*Error\b", answer["text"]))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--json", type=Path)
    parser.add_argument("--evidence", type=Path, help="write the deciding piece for every verdict")
    options = parser.parse_args()
    cases = json.loads((options.work / "cases.json").read_text("utf-8"))
    servers = json.loads((HERE / "servers.json").read_text("utf-8"))
    results: dict[str, Any] = {}
    evidence = []
    for name in servers:
        row: dict[str, Any] = {"calls": 0, "errors": 0, "bytes": []}
        for group in GROUPS:
            row[group] = dict.fromkeys(VERDICTS, 0)
        for case, info in cases.items():
            path = options.work / "answers" / name / f"{case}.json"
            if not path.exists():
                continue
            answers = json.loads(path.read_text("utf-8"))
            good = [
                (item["tool"], re.sub(TELLING_NAMES, "(name)", item["text"][:LIMIT], flags=re.I))
                for item in answers
                if not failed(item) and item["tool"] not in NOT_ABOUT_CAPTURE
            ]
            row["calls"] += len(answers)
            row["errors"] += sum(failed(item) for item in answers)
            row["bytes"].append(sum(len(item["text"].encode()) for item in answers))
            for problem in GROUPS[info["group"]][info["file"]]:
                verdict, piece = judge(problem, good)
                row[info["group"]][verdict] += 1
                evidence.append([name, info["file"], problem.name, verdict, piece])
        if row["bytes"]:
            row["median_bytes"] = int(statistics.median(row.pop("bytes")))
            results[name] = row
    totals = {
        group: sum(len(problems) for problems in captures.values())
        for group, captures in GROUPS.items()
    }
    print("diagnosed / listed / mentioned")
    heads = "".join(f"{f'{group} ({totals[group]})':>14}" for group in GROUPS)
    print(f"{'server':24}{heads}{'calls':>8}{'errors':>8}{'kB/capture':>12}")
    for name in sorted(results, key=lambda key: -sum(results[key][g]["diagnosed"] for g in GROUPS)):
        row = results[name]
        cells = "".join(
            f"{'/'.join(str(row[group][verdict]) for verdict in VERDICTS[:3]):>14}"
            for group in GROUPS
        )
        size = row["median_bytes"] / 1000
        print(f"{name:24}{cells}{row['calls']:>8}{row['errors']:>8}{size:>12.1f}")
    if options.json:
        options.json.write_text(
            json.dumps({"problems": totals, "servers": results}, indent=2) + "\n", "utf-8"
        )
    if options.evidence:
        lines = ["\t".join(item) for item in evidence]
        options.evidence.write_text("\n".join(lines) + "\n", "utf-8")


if __name__ == "__main__":
    main()
