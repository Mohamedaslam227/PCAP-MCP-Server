"""Pass MCP messages between stdin/stdout and a server that only speaks HTTP with SSE.

python sse_bridge.py http://127.0.0.1:3000/sse COMMAND [ARGUMENT ...]
"""

import subprocess
import sys
import time

import anyio
from mcp.client.sse import sse_client
from mcp.server.stdio import stdio_server


async def copy(source, target) -> None:
    async for message in source:
        if isinstance(message, Exception):
            raise message
        await target.send(message)


async def connect(url: str) -> None:
    async with (
        sse_client(url, sse_read_timeout=900) as (read, write),
        stdio_server() as (requests, answers),
        anyio.create_task_group() as group,
    ):
        group.start_soon(copy, read, answers)
        group.start_soon(copy, requests, write)


def main() -> None:
    url, *command = sys.argv[1:]
    server = subprocess.Popen(command, stdout=sys.stderr)
    try:
        for attempt in range(60):
            try:
                anyio.run(connect, url)
                return
            except BaseExceptionGroup:
                if attempt == 59 or server.poll() is not None:
                    raise
                time.sleep(0.5)
    finally:
        server.terminate()


if __name__ == "__main__":
    main()
