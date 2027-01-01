"""Wi-Fi discovery MCP tools."""

from typing import Any

from pcapiq.bootstrap import container


def get_wifi_networks(capture_id: str, limit: int = 100) -> dict[str, Any]:
    """Discover Wi-Fi networks (one entry per BSSID) from beacons and probe responses.

    Reports SSID (including hidden SSIDs revealed by probe responses), channel,
    frequency, band, security mode from the RSN/WPA elements, management frame
    protection (802.11w/PMF), 802.11r fast roaming support, beacon interval,
    and beacon signal strength at the capture point. When the AP advertises a
    BSS Load element, ``ap_reported_load`` gives its own station count and
    channel utilization; otherwise it is null. Findings flag open, WEP,
    hidden, and weakly received networks; each finding includes a Wireshark
    display filter matching exactly ``evidence.frame_count`` frames. The first
    call on a capture builds a packet index; later calls reuse it.

    Args:
        capture_id: ID of a currently loaded capture.
        limit: Maximum networks to return (sorted by beacon count), 1 to 1000.

    Returns:
        Networks, total and truncated counts, severity-sorted findings with
        evidence, and the thresholds applied.
    """
    return container().wifi.networks(capture_id, limit)


def get_wifi_clients(capture_id: str, bssid: str = "", limit: int = 100) -> dict[str, Any]:
    """Discover Wi-Fi client stations and assess their link health.

    A client is any unicast transmitter that is not a BSSID. For each client:
    associated BSSID and SSID, frames and bytes sent and received, data-frame
    retry rate, received signal statistics, 4-way handshake messages seen, and
    deauthentication/disassociation events with decoded reason codes.
    Findings flag low signal, high retry rate, incomplete handshakes (for
    example a wrong passphrase), disconnects, and failed authentication or
    association, each with a Wireshark display filter and example frames.

    Args:
        capture_id: ID of a currently loaded capture.
        bssid: Optional AP BSSID; only clients associated with it are returned.
        limit: Maximum clients to return (sorted by frames sent), 1 to 1000.

    Returns:
        Clients, total and truncated counts, severity-sorted findings with
        evidence, and the thresholds applied.
    """
    return container().wifi.clients(capture_id, bssid, limit)
