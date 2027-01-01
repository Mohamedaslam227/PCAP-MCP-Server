"""Start one server from the comparison in a locked-down container and talk MCP to it.

Only the standard library is used, so this runs anywhere Docker does. A server
gets the test captures read-only and nothing else: no network, no home folder,
no extra privileges, and limits on memory, processors, and processes.
"""

from __future__ import annotations

import json
from pathlib import Path
import queue
import subprocess
import threading
import time
from typing import Any
import uuid

LIMITS = {"memory": "2g", "cpus": "3", "pids": "512"}


class ServerError(RuntimeError):
    """The server answered with an error, stopped, or took too long."""


class Server:
    def __init__(
        self,
        name: str,
        captures: Path,
        *,
        environment: dict[str, str] | None = None,
        command: list[str] | None = None,
        docker_options: list[str] | None = None,
    ) -> None:
        self.container = f"pcap-bench-{name}-{uuid.uuid4().hex[:8]}"
        arguments = ["docker", "run", "-i", "--rm", "--name", self.container]
        arguments += docker_options or ["--network", "none", "--cap-drop", "ALL"]
        arguments += ["--security-opt", "no-new-privileges", "--read-only"]
        arguments += [
            "--tmpfs",
            "/tmp:size=1g,mode=1777",
            "--tmpfs",
            "/home/bench:uid=1000,size=1g",
        ]
        arguments += ["--memory", LIMITS["memory"], "--memory-swap", LIMITS["memory"]]
        arguments += ["--cpus", LIMITS["cpus"], "--pids-limit", LIMITS["pids"]]
        arguments += ["--volume", f"{captures.resolve()}:/captures:ro"]
        if "--workdir" not in arguments:
            arguments += ["--workdir", "/home/bench"]
        for key, value in (environment or {}).items():
            arguments += ["--env", f"{key}={value}"]
        arguments += [f"pcap-bench/{name}", *(command or [])]
        self.started = time.perf_counter()
        self.process = subprocess.Popen(
            arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        self.messages: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self.errors: list[str] = []
        self.noise = 0  # lines on stdout that are not protocol messages
        self.next_id = 0
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_errors, daemon=True).start()

    def _read(self) -> None:
        assert self.process.stdout
        for line in self.process.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                self.noise += bool(line.strip())
                continue
            if isinstance(message, dict):
                self.messages.put(message)
        self.messages.put(None)

    def _read_errors(self) -> None:
        assert self.process.stderr
        for line in self.process.stderr:
            self.errors = [*self.errors[-40:], line.decode(errors="replace").rstrip()]

    def _send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin
        try:
            self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n")
            self.process.stdin.flush()
        except OSError as error:
            raise ServerError(f"stopped: {' | '.join(self.errors[-3:])}") from error

    def request(self, method: str, params: dict[str, Any], timeout: float) -> dict[str, Any]:
        self.next_id += 1
        wanted = self.next_id
        self._send({"id": wanted, "method": method, "params": params})
        deadline = time.perf_counter() + timeout
        while True:
            try:
                message = self.messages.get(timeout=max(0.01, deadline - time.perf_counter()))
            except queue.Empty:
                raise ServerError(f"no answer to {method} in {timeout:.0f} s") from None
            if message is None:
                raise ServerError(f"stopped: {' | '.join(self.errors[-3:])}")
            if message.get("id") == wanted and "method" not in message:
                if "error" in message:
                    raise ServerError(str(message["error"].get("message", message["error"])))
                return message["result"]
            if "id" in message and "method" in message:  # the server asks us something
                self._send({"id": message["id"], "error": {"code": -32601, "message": "no"}})

    def initialize(self, timeout: float = 60) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "pcap-bench", "version": "1"},
            },
            timeout,
        )
        self._send({"method": "notifications/initialized"})
        return result

    def tools(self, timeout: float = 30) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        cursor = None
        while True:
            page = self.request("tools/list", {"cursor": cursor} if cursor else {}, timeout)
            found += page["tools"]
            cursor = page.get("nextCursor")
            if not cursor:
                return found

    def call(
        self, tool: str, arguments: dict[str, Any], timeout: float = 60
    ) -> tuple[str, float, bool]:
        """Return the text of the answer, the seconds it took, and whether it is an error."""
        start = time.perf_counter()
        result = self.request("tools/call", {"name": tool, "arguments": arguments}, timeout)
        seconds = time.perf_counter() - start
        text = "\n".join(item.get("text", "") for item in result.get("content", []))
        if not text and "structuredContent" in result:
            text = json.dumps(result["structuredContent"])
        return text, seconds, bool(result.get("isError"))

    def close(self) -> None:
        # Only this container, by its own unique name.
        subprocess.run(["docker", "rm", "-f", self.container], capture_output=True, check=False)
        self.process.wait(timeout=20)

    def __enter__(self) -> Server:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
