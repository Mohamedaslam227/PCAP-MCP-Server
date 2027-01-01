"""MCP server construction."""

from mcp.server import MCPServer

from pcapiq import __version__
from pcapiq.api.tools import register_tools
from pcapiq.bootstrap import container

INSTRUCTIONS = (
    "Analyze Wi-Fi (802.11) and network PCAP/PCAPNG files with TShark. Start with "
    'load_capture. For "what is wrong?", call diagnose_capture next and follow the '
    "next_step of each problem; otherwise use get_capture_overview. "
    "Findings include a Wireshark display filter and example frame numbers; cite them "
    "so the engineer can verify each claim in Wireshark, and use dissect_packet on "
    "example frames for detail."
)


def create_server(toolsets: str | None = None) -> MCPServer:
    """Build the server. ``toolsets`` overrides PCAPIQ_TOOLSETS when given."""
    settings = container().settings
    server = MCPServer("PcapIQ", instructions=INSTRUCTIONS, version=__version__)
    register_tools(server, toolsets if toolsets is not None else settings.toolsets)
    return server
