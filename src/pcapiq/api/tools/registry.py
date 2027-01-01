"""Central MCP tool catalog, grouped into toolsets.

MCP clients slow down, and some cap the number of tools (VS Code allows 128
per request across all servers), so tools are registered only for the
toolsets enabled with ``PCAPIQ_TOOLSETS`` or ``--toolsets``. ``core`` is
always enabled because every other tool needs a loaded capture.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from mcp.types import ToolAnnotations

from pcapiq.api.error_boundary import tool_boundary
from pcapiq.schemas.errors import ConfigurationError

from .analysis_tools import (
    get_capture_metadata,
    get_capture_overview,
    get_capture_time_range,
    validate_capture,
)
from .capture_tools import (
    list_loaded_captures,
    load_capture,
    reload_capture,
    set_decryption_keys,
    unload_capture,
)
from .export_tools import export_filtered_capture
from .packet_tools import (
    dissect_packet,
    filter_packets,
    get_ap_packets,
    get_client_packets,
    get_flow_packets,
    get_packet_timeline,
    get_packets_between_frames,
    get_packets_by_time_range,
    get_related_packets,
    get_transaction_packets,
)
from .wifi_tools import (
    analyze_channel_airtime,
    analyze_roaming,
    diagnose_capture,
    diagnose_client_connection,
    get_wifi_clients,
    get_wifi_networks,
)

TOOLSETS: dict[str, str] = {
    "core": "Capture lifecycle, overview, validation, filtering, and dissection (always on).",
    "wifi": "Wi-Fi diagnosis: networks, clients, link health, connections, airtime, and roaming.",
    "packets": "Targeted packet retrieval (time/frame ranges, flows, clients, APs, transactions) and filtered export.",
}
DEFAULT_TOOLSETS: tuple[str, ...] = ("core", "wifi")
ALWAYS_ON = "core"


@dataclass(frozen=True, slots=True)
class ToolSpec:
    function: Callable[..., dict[str, Any]]
    toolset: str
    read_only: bool = True
    destructive: bool = False
    idempotent: bool = True

    @property
    def name(self) -> str:
        return self.function.__name__

    @property
    def title(self) -> str:
        special = {"wifi": "Wi-Fi", "ap": "AP"}
        text = " ".join(special.get(word, word) for word in self.name.split("_"))
        return text[0].upper() + text[1:]

    def annotations(self) -> ToolAnnotations:
        return ToolAnnotations(
            title=self.title,
            read_only_hint=self.read_only,
            destructive_hint=self.destructive,
            idempotent_hint=self.idempotent,
            open_world_hint=False,
        )


# Lifecycle tools change server session state but never touch capture files.
_SESSION = {"read_only": False, "destructive": False}

TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(load_capture, "core", **_SESSION),
    ToolSpec(list_loaded_captures, "core"),
    ToolSpec(unload_capture, "core", **_SESSION),
    ToolSpec(reload_capture, "core", **_SESSION),
    ToolSpec(set_decryption_keys, "core", **_SESSION),
    ToolSpec(get_capture_overview, "core"),
    ToolSpec(get_capture_metadata, "core"),
    ToolSpec(get_capture_time_range, "core"),
    ToolSpec(validate_capture, "core"),
    ToolSpec(filter_packets, "core"),
    ToolSpec(dissect_packet, "core"),
    ToolSpec(diagnose_capture, "wifi"),
    ToolSpec(get_wifi_networks, "wifi"),
    ToolSpec(get_wifi_clients, "wifi"),
    ToolSpec(diagnose_client_connection, "wifi"),
    ToolSpec(analyze_channel_airtime, "wifi"),
    ToolSpec(analyze_roaming, "wifi"),
    ToolSpec(get_packets_by_time_range, "packets"),
    ToolSpec(get_packets_between_frames, "packets"),
    ToolSpec(get_related_packets, "packets"),
    ToolSpec(get_packet_timeline, "packets"),
    ToolSpec(get_flow_packets, "packets"),
    ToolSpec(get_client_packets, "packets"),
    ToolSpec(get_ap_packets, "packets"),
    ToolSpec(get_transaction_packets, "packets"),
    ToolSpec(
        export_filtered_capture,
        "packets",
        read_only=False,
        destructive=True,  # may overwrite an existing output file when overwrite=true
        idempotent=False,
    ),
)

TOOL_FUNCTIONS = tuple(spec.function for spec in TOOL_SPECS)


def resolve_toolsets(spec: str | Iterable[str] | None) -> tuple[str, ...]:
    """Turn ``"core,wifi"`` / ``"all"`` / None into a validated toolset tuple."""
    if spec is None:
        names: list[str] = list(DEFAULT_TOOLSETS)
    elif isinstance(spec, str):
        names = [part.strip().lower() for part in spec.split(",") if part.strip()]
        if not names:
            names = list(DEFAULT_TOOLSETS)
    else:
        names = [part.strip().lower() for part in spec if part.strip()]

    if "all" in names:
        return tuple(TOOLSETS)
    unknown = sorted(set(names) - set(TOOLSETS))
    if unknown:
        raise ConfigurationError(
            f"Unknown toolset(s): {', '.join(unknown)}. Available: {', '.join(TOOLSETS)}, or 'all'."
        )
    ordered = [ALWAYS_ON, *[name for name in names if name != ALWAYS_ON]]
    return tuple(dict.fromkeys(ordered))


def enabled_specs(toolsets: Iterable[str]) -> tuple[ToolSpec, ...]:
    enabled = set(toolsets)
    return tuple(spec for spec in TOOL_SPECS if spec.toolset in enabled)


def register_tools(server: Any, toolsets: str | Iterable[str] | None = None) -> tuple[str, ...]:
    """Register the tools of the enabled toolsets; returns the toolsets used."""
    resolved = resolve_toolsets(toolsets)
    for spec in enabled_specs(resolved):
        server.tool(title=spec.title, annotations=spec.annotations())(tool_boundary(spec.function))
    return resolved
