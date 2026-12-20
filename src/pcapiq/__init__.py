"""PcapIQ: Wi-Fi PCAP analysis MCP server."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("pcapiq")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0.0.0+source"
