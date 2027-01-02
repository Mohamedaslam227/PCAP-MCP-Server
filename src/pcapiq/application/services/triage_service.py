"""Answer "what is wrong in this capture?" in one call.

Runs every Wi-Fi check over all networks, clients, and channels, drops findings
that restate a better one, groups what has the same cause, and ranks the result.
It adds no analysis of its own: each problem names the tool that explains it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.wifi_service import WifiService, validate_limit
from pcapiq.schemas.findings import SEVERITY_ORDER
from pcapiq.schemas.ports import PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

MAX_LISTED = 1000  # the most one analyzer accepts
MAX_AFFECTED = 10
Finding = Mapping[str, Any]


@dataclass(frozen=True)
class _Kind:
    """How to present one kind of finding when several clients or APs share it."""

    summary: str
    tool: str
    scope: str = "client"  # or "network": affects everyone on it


KINDS: dict[str, _Kind] = {
    "CONN-ATTEMPT-FAILED": _Kind(
        "Clients failed to connect at {failed_step}", "diagnose_client_connection"
    ),
    "CONN-SLOW-JOIN": _Kind("Clients connected slowly", "diagnose_client_connection"),
    "CONN-AUTH-ASSOC-FAILURE": _Kind("Clients were refused", "diagnose_client_connection"),
    "SEC-HANDSHAKE-INCOMPLETE": _Kind(
        "Clients did not finish the key handshake", "diagnose_client_connection"
    ),
    "CONN-DISCONNECT": _Kind("Clients were disconnected", "diagnose_client_connection"),
    "ROAM-FAILED": _Kind("Clients failed to roam", "analyze_roaming"),
    "ROAM-SLOW": _Kind("Clients roamed slowly", "analyze_roaming"),
    "ROAM-PING-PONG": _Kind("Clients bounced between APs", "analyze_roaming"),
    "MAC-HIGH-RETRY": _Kind("Clients retransmit a lot", "get_wifi_clients"),
    "RF-LOW-CLIENT-SIGNAL": _Kind("Clients have a weak signal", "get_wifi_clients"),
    "NET-DUPLICATE-IP": _Kind("Addresses used by two devices", "get_wifi_clients"),
    "AIR-SLOW-CLIENT": _Kind(
        "Slow clients take most of the airtime", "analyze_channel_airtime", "network"
    ),
    "AIR-HIGH-UTILIZATION": _Kind("Channels are busy", "analyze_channel_airtime", "network"),
    "AIR-BEACON-OVERHEAD": _Kind(
        "Beacons use much of the channels", "analyze_channel_airtime", "network"
    ),
    "AIR-RETRY-OVERHEAD": _Kind(
        "Retransmissions use much of the channels", "analyze_channel_airtime", "network"
    ),
    "SEC-DEAUTH-FLOOD": _Kind("Floods of disconnect frames", "get_wifi_networks", "network"),
    "SEC-MIXED-SECURITY": _Kind(
        "Network names offered with different security", "get_wifi_networks", "network"
    ),
    "SEC-UNENCRYPTED-DATA": _Kind(
        "Protected networks that send data unencrypted", "get_wifi_networks", "network"
    ),
    "SEC-OPEN-NETWORK": _Kind("Networks without encryption", "get_wifi_networks", "network"),
    "SEC-WEP": _Kind("Networks using WEP", "get_wifi_networks", "network"),
    "SEC-NO-PMF": _Kind(
        "Networks without management frame protection", "get_wifi_networks", "network"
    ),
    "CFG-FT-WITHOUT-KEY-TYPE": _Kind(
        "APs that advertise fast roaming without a key type for it", "get_wifi_networks", "network"
    ),
    "CFG-HIDDEN-SSID": _Kind("Hidden networks", "get_wifi_networks", "network"),
    "RF-WEAK-AP-SIGNAL": _Kind(
        "APs received weakly at the capture point", "get_wifi_networks", "network"
    ),
}
PER_CLIENT_TOOLS = frozenset({"diagnose_client_connection", "analyze_roaming"})
DEFAULT_KIND = _Kind("Other findings", "filter_packets")

# For the same client, the first says more than the others, which rest on the same frames.
RESTATED_BY = {
    "CONN-ATTEMPT-FAILED": ("CONN-AUTH-ASSOC-FAILURE", "SEC-HANDSHAKE-INCOMPLETE", "ROAM-FAILED"),
}


class TriageService:
    def __init__(
        self,
        repository: CaptureRepository,
        index: PacketIndexProvider,
        wifi: WifiService,
        connection: ConnectionService,
        airtime: AirtimeService,
        roaming: RoamingService,
    ) -> None:
        self._repository = repository
        self._index = index
        self._wifi = wifi
        self._connection = connection
        self._airtime = airtime
        self._roaming = roaming

    def diagnose(self, capture_id: str, limit: int = 20) -> dict[str, Any]:
        validate_limit(limit)
        capture = self._repository.get(capture_id)
        index = self._index.get(capture)
        with index.connect() as db:
            packets, first, last, wifi_frames, truncated, encrypted, addresses = db.execute(
                "SELECT COUNT(*), MIN(time_epoch), MAX(time_epoch), COUNT(subtype), "
                "COALESCE(SUM(cap_len < len), 0), "
                "COALESCE(SUM(subtype BETWEEN 32 AND 47 AND protected), 0), COUNT(arp_src_ip) "
                "FROM packets"
            ).fetchone()
        base = {
            "capture_id": capture.capture_id,
            "packet_count": packets,
            "duration_seconds": round(last - first, 3) if first is not None else None,
        }
        if not wifi_frames:
            return {
                **base,
                "verdict": "This capture has no Wi-Fi (802.11) frames, so there was nothing to "
                "diagnose. Use get_capture_overview to see what it contains.",
                "checked": None,
                "problem_count": 0,
                "problems": [],
                "truncated": False,
                "limits": [index.file_problem] if index.file_problem else [],
            }

        networks = self._wifi.networks(capture_id, MAX_LISTED)
        clients = self._wifi.clients(capture_id, "", MAX_LISTED)
        connections = self._connection.diagnose_all(capture_id)
        airtime = self._airtime.analyze(capture_id)
        roaming = self._roaming.analyze(capture_id, None, 1)
        findings = [
            finding
            for source in (connections, roaming, clients, airtime, networks)
            for finding in source["findings"]
        ]
        problems = _rank(_without_restatements(findings))
        limits = _limits(networks, clients, connections, airtime, roaming, truncated)
        if index.damaged_frames:
            limits.append(
                f"{index.damaged_frames} frame(s) were damaged on the air, and the radio marked "
                "them as such. They count as airtime, but their contents were not used."
            )
        if index.file_problem:
            limits.insert(0, index.file_problem)
        if encrypted and not addresses:
            limits.append(
                "The data is encrypted, so IP addresses and DHCP could not be checked. "
                + (
                    "The decryption keys did not open it: the passphrase or network name is wrong, "
                    "or the capture misses the clients' key handshakes."
                    if capture.decryption_keys
                    else "set_decryption_keys makes them readable if you have the network's "
                    "passphrase."
                )
            )
        return {
            **base,
            "verdict": _verdict(problems),
            "checked": {
                "networks": networks["total_networks"],
                "clients": clients["total_clients"],
                "connection_attempts": connections["outcomes"],
                "roams": roaming["roam_count"],
                "channels": [item["channel"] for item in airtime["channels"]],
            },
            "problem_count": len(problems),
            "problems": problems[:limit],
            "truncated": len(problems) > limit,
            "limits": limits,
        }


def _without_restatements(findings: Sequence[Finding]) -> list[Finding]:
    present = {(finding["id"], finding["subject"]) for finding in findings}
    hidden = {
        (weaker, subject)
        for finding_id, subject in present
        for weaker in RESTATED_BY.get(finding_id, ())
    }
    return [item for item in findings if (item["id"], item["subject"]) not in hidden]


def _rank(findings: Sequence[Finding]) -> list[dict[str, Any]]:
    """One entry per cause: worst first, then what affects a whole network, then the most clients."""
    groups: dict[tuple[str, Any, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        step = finding["metrics"].get("failed_step")
        groups[(finding["id"], step, finding["severity"])].append(finding)

    def order(items: list[Finding]) -> tuple[Any, ...]:
        kind = KINDS.get(items[0]["id"], DEFAULT_KIND)
        return (
            SEVERITY_ORDER[items[0]["severity"]],
            kind.scope != "network",
            -len({item["subject"] for item in items}),
            items[0]["id"],
        )

    return [
        _problem(rank, items)
        for rank, items in enumerate(sorted(groups.values(), key=order), start=1)
    ]


def _problem(rank: int, items: Sequence[Finding]) -> dict[str, Any]:
    example = max(items, key=lambda item: item["evidence"]["frame_count"])
    kind = KINDS.get(example["id"], DEFAULT_KIND)
    affected = sorted({item["subject"] for item in items})
    access_points = example["metrics"].get("access_points")
    count = access_points if isinstance(access_points, int) else len(affected)
    title = example["title"]
    if len(affected) > 1:
        summary = kind.summary.format_map(defaultdict(str, example["metrics"]))
        title = f"{summary} ({len(affected)} affected). For example: {title}"
    return {
        "rank": rank,
        "id": example["id"],
        "severity": example["severity"],
        "confidence": example["confidence"],
        "scope": kind.scope,
        "title": title,
        "affected_count": count,
        "affected": affected[:MAX_AFFECTED],
        "evidence": example["evidence"],
        "next_step": _next_step(kind.tool, example["subject"]),
    }


def _next_step(tool: str, subject: str) -> dict[str, Any]:
    return {"tool": tool, "arguments": {"client_mac": subject} if tool in PER_CLIENT_TOOLS else {}}


def _verdict(problems: Sequence[Mapping[str, Any]]) -> str:
    counts = {
        severity: sum(1 for item in problems if item["severity"] == severity)
        for severity in SEVERITY_ORDER
    }
    if counts["critical"] or counts["warning"]:
        return (
            f"{counts['critical']} critical problem(s) and {counts['warning']} warning(s). "
            f"Most important: {problems[0]['title']}"
        )
    if problems:
        return f"No problems found; {counts['info']} note(s) for information."
    return "No problems found by these checks."


def _limits(
    networks: Mapping[str, Any],
    clients: Mapping[str, Any],
    connections: Mapping[str, Any],
    airtime: Mapping[str, Any],
    roaming: Mapping[str, Any],
    truncated_packets: int,
) -> list[str]:
    """What this capture cannot show, so that silence is not mistaken for health."""
    limits = []
    if roaming["coverage_note"]:
        limits.append(roaming["coverage_note"])
    if not airtime["airtime_available"]:
        limits.append(
            "The frames carry no data rate, so channel airtime could not be checked. Capture with "
            "radiotap headers to include it."
        )
    if all(item["signal_dbm"]["samples"] == 0 for item in clients["clients"]) and all(
        item["signal_dbm"]["samples"] == 0 for item in networks["networks"]
    ):
        limits.append("The frames carry no signal strength, so weak signal could not be checked.")
    if not networks["total_networks"]:
        limits.append(
            "No beacons were captured, so network names and security settings are unknown."
        )
    already_on = sum(
        1
        for item in clients["clients"]
        if item["data_frames"] and item["mac"] not in connections["clients"]
    )
    if already_on:
        limits.append(
            f"{already_on} client(s) were already connected when they first appear, so how they "
            "joined, and any trouble they had, is not visible."
        )
    unknown = connections["outcomes"]["incomplete"]
    if unknown:
        limits.append(
            f"{unknown} connection attempt(s) have no visible ending: the capture stops or misses "
            "frames before the result."
        )
    thresholds = clients["thresholds_used"]
    unproven = sum(
        1
        for item in clients["clients"]
        if (item["retry_rate"] or 0) > thresholds["high_retry_rate"]
        and (
            item["data_frames"] < thresholds["min_frames_for_rates"]
            or item["retry_rate_at_least"] <= thresholds["high_retry_rate"]
        )
    )
    if unproven:
        limits.append(
            f"{unproven} client(s) retransmitted more than {thresholds['high_retry_rate']:.0%} of "
            "their data frames, but sent too few frames to tell a problem from chance. Capture "
            "for longer to be sure."
        )
    if truncated_packets:
        limits.append(
            f"{truncated_packets} packet(s) were cut short when captured, so details may be missing."
        )
    for name, result in (("networks", networks), ("clients", clients)):
        if result["truncated"]:
            limits.append(
                f"Signal and retries were checked for the {MAX_LISTED} most active {name} only."
            )
    return limits
