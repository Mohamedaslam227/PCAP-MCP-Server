"""Contract tests: start the server over stdio exactly as an MCP client does."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

import anyio
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.api.tools import TOOL_SPECS, resolve_toolsets
from pcapiq.api.tools.registry import enabled_specs
from pcapiq.schemas.errors import DependencyNotFoundError

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "wifi" / "wifi_office.pcap"


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


class McpProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.cache = TemporaryDirectory()
        self.addCleanup(self.cache.cleanup)

    def session(self, *arguments: str) -> StdioServerParameters:
        return StdioServerParameters(
            command=sys.executable,
            args=["-m", "pcapiq", *arguments],
            env={"PCAPIQ_CACHE_DIR": self.cache.name, "PCAPIQ_LOG_LEVEL": "WARNING"},
        )

    def run_client(self, parameters: StdioServerParameters, body) -> object:  # type: ignore[no-untyped-def]
        async def main():  # type: ignore[no-untyped-def]
            with open(os.devnull, "w") as errors:
                async with (
                    stdio_client(parameters, errlog=errors) as streams,
                    ClientSession(*streams) as session,
                ):
                    await session.initialize()
                    return await body(session)

        return anyio.run(main)

    def test_default_and_all_tool_lists(self) -> None:
        async def names(session: ClientSession) -> list:
            return (await session.list_tools()).tools

        default = self.run_client(self.session(), names)
        self.assertEqual(len(default), len(enabled_specs(resolve_toolsets(None))))
        every = self.run_client(self.session("--toolsets", "all"), names)
        self.assertEqual({tool.name for tool in every}, {spec.name for spec in TOOL_SPECS})
        for tool in every:
            with self.subTest(tool=tool.name):
                self.assertTrue(tool.title)
                self.assertIsNotNone(tool.annotations)
                self.assertFalse(tool.annotations.open_world_hint)

    @unittest.skipUnless(tshark_available(), "TShark is not installed")
    def test_calls_and_error_flag(self) -> None:
        async def body(session: ClientSession) -> tuple:
            loaded = await session.call_tool("load_capture", {"file_path": str(FIXTURE)})
            overview = await session.call_tool(
                "get_capture_overview", {"capture_id": "wifi_office"}
            )
            missing = await session.call_tool("get_wifi_clients", {"capture_id": "nope"})
            return loaded, overview, missing

        loaded, overview, missing = self.run_client(self.session(), body)
        self.assertFalse(loaded.is_error)
        self.assertEqual(json.loads(loaded.content[0].text)["data"]["capture_id"], "wifi_office")
        self.assertEqual(json.loads(overview.content[0].text)["data"]["packet_count"], 362)
        self.assertTrue(missing.is_error)
        self.assertEqual(json.loads(missing.content[0].text)["error"]["code"], "CAPTURE_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
