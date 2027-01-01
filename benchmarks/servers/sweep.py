"""Ask every server everything it can answer about a capture without extra knowledge.

    python sweep.py WORK_FOLDER [--servers NAME ...] [--captures case01 ...]

The rule is the same for every server: call each tool that needs nothing but
the capture, with its default settings. Tools that need a filter, an address,
or a stream number are left out, because choosing one already takes an idea of
the problem. A tool that needs one value from a fixed list is called with each.
Answers are saved unchanged in WORK_FOLDER/answers; score.py reads them.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import time
from typing import Any

from client import Server, ServerError

HERE = Path(__file__).resolve().parent
SERVERS: dict[str, dict[str, Any]] = json.loads((HERE / "servers.json").read_text("utf-8"))
PATH_INPUTS = re.compile(r"^(path|file|file_?path|filepath|pcap_?(file|path)|capture_?file)$", re.I)
# Tools that record, write files, manage the server, or open a window.
SKIP = re.compile(
    r"live|start_|stop_|^load_|^unload|^reload|export|convert|split|merge|decrypt|open_file"
    r"|set_|_case$|comment|validate$|complete$|get_preference|embed|shift|remove_dup|slice"
)


def open_name(server: dict[str, Any], tool: dict[str, Any]) -> str | None:
    """The input that names the capture, or None when the tool has no such input."""
    inputs = tool["inputSchema"].get("properties", {})
    if "open" in server:
        return next((name for name in ("capture_id", "alias") if name in inputs), None)
    return next((name for name in inputs if PATH_INPUTS.match(name)), None)


def plan(name: str, tools: list[dict[str, Any]], target: str) -> list[tuple[str, dict[str, Any]]]:
    calls: list[tuple[str, dict[str, Any]]] = [
        (tool, {key: value.replace("{capture}", target) for key, value in arguments.items()})
        for tool, arguments in SERVERS[name].get("extra_calls", [])
    ]
    for tool in tools:
        capture = open_name(SERVERS[name], tool)
        if capture is None or SKIP.search(tool["name"]):
            continue
        schema = tool["inputSchema"]
        needed = [item for item in schema.get("required", []) if item != capture]
        if not needed:
            calls.append((tool["name"], {capture: target}))
        elif len(needed) == 1:
            choices = schema["properties"][needed[0]].get("enum", [])
            calls += [(tool["name"], {capture: target, needed[0]: item}) for item in choices]
    return calls


def sweep(name: str, work: Path, captures: list[str], timeout: float) -> str:
    folder = work / "answers" / name
    folder.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    server: Server | None = None
    tools: list[dict[str, Any]] = []
    restarts = failures = count = 0
    for capture in captures:
        path, answers = f"/captures/{capture}", []
        queue: list[tuple[str, dict[str, Any]]] | None = None
        while queue is None or queue:
            try:
                if server is None:
                    environment = SERVERS[name].get("environment")
                    server = Server(name, work / "captures", environment=environment)
                    server.initialize()
                    tools = server.tools()
                    opened = ""
                if "open" in SERVERS[name] and opened != capture:
                    tool, argument = SERVERS[name]["open"]
                    text, _, failed = server.call(tool, {argument: path}, timeout)
                    if failed:
                        raise ServerError(f"cannot open: {text[:200]}")
                    found = re.search(r'"?(?:capture_id|alias)"?\s*[:=]\s*"?([\w.-]+)', text)
                    target, opened = (found[1] if found else Path(capture).stem), capture
                elif "open" not in SERVERS[name]:
                    target = path
                if queue is None:
                    queue = plan(name, tools, target)
            except ServerError as error:
                answers.append({"tool": "(start or open)", "error": True, "text": str(error)})
                if server:
                    server.close()
                server, queue = None, []
                break
            while queue:
                tool, arguments = queue.pop(0)
                count += 1
                try:
                    text, seconds, failed = server.call(tool, arguments, timeout)
                except ServerError as error:
                    answers.append(
                        {"tool": tool, "input": arguments, "error": True, "text": str(error)}
                    )
                    failures += 1
                    if "no answer" in str(error) or "stopped" in str(error):
                        server.close()
                        server = None
                        restarts += 1
                        break  # start it again and go on with the next tool
                    continue
                failures += failed
                answers.append(
                    {
                        "tool": tool,
                        "input": arguments,
                        "error": failed,
                        "seconds": round(seconds, 3),
                    }
                    | {"text": text}
                )
                if failed and re.search(SERVERS[name].get("restart_after", "(?!)"), text):
                    server.close()  # it runs but can no longer answer, so give it a fresh start
                    server = None
                    restarts += 1
                    break
        (folder / f"{capture}.json").write_text(json.dumps(answers, indent=1), "utf-8")
    if server:
        server.close()
    minutes = (time.perf_counter() - started) / 60
    return f"{name}: {count} calls, {failures} errors, {restarts} restarts, {minutes:.1f} min"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("--servers", nargs="+", default=list(SERVERS))
    parser.add_argument("--captures", nargs="+")
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--at-once", type=int, default=4)
    options = parser.parse_args()
    captures = options.captures or json.loads((options.work / "cases.json").read_text())
    with ThreadPoolExecutor(options.at_once) as pool:
        jobs = {
            name: pool.submit(sweep, name, options.work, list(captures), options.timeout)
            for name in options.servers
        }
        for name, job in jobs.items():
            try:
                print(job.result(), flush=True)
            except Exception as error:  # noqa: BLE001 - one broken server must not stop the rest
                print(f"{name}: benchmark error: {error!r}", flush=True)


if __name__ == "__main__":
    main()
