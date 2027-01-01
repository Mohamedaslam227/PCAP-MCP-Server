"""Wi-Fi discovery and diagnosis MCP tools."""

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


def diagnose_client_connection(capture_id: str, client_mac: str, limit: int = 20) -> dict[str, Any]:
    """Explain why a Wi-Fi client could not connect, or what made connecting slow.

    Splits the capture into this client's connection attempts and follows each
    one step by step: authentication, association, 802.1X/EAP, 4-way key
    handshake, DHCP, and first data. Every step has a status, duration, and
    frame numbers, and failures have a plain-language diagnosis, such as a
    wrong passphrase, a RADIUS rejection, a full AP, or no DHCP answer. For
    802.1X it separates time spent waiting on the network (AP and RADIUS) from
    time waiting on the client. Use ``get_wifi_clients`` first to find the MAC.

    DHCP is only visible on open networks or after ``set_decryption_keys``. A
    step marked ``inferred`` had frames missing from the capture, but later
    frames show it finished. The capture shows only the channel it was taken
    on, so a missing answer can also mean the answer was not captured.

    Args:
        capture_id: ID of a currently loaded capture.
        client_mac: Client MAC address such as ``aa:bb:cc:dd:ee:ff``.
        limit: Maximum attempts to describe, 1 to 1000. Outcome counts always
            cover every attempt.

    Returns:
        Attempt count, connected/failed/incomplete totals, each attempt with
        its steps, diagnosis, timing and disconnect reason, and findings with
        Wireshark display filters.
    """
    return container().connection.diagnose(capture_id, client_mac, limit)


def analyze_channel_airtime(capture_id: str, limit: int = 10) -> dict[str, Any]:
    """Show who uses each Wi-Fi channel's airtime, and what wastes it.

    Use this when Wi-Fi is slow although the signal is good. For each channel it
    reports how much of the time captured frames fill, the split between data,
    retransmissions, beacons, other management, and control frames, and the
    networks and devices that use the most. Findings flag busy channels, beacon
    overhead from too many SSIDs or low rates, retransmission overhead, and slow
    clients that take far more airtime than the data they send.

    Utilization is a lower bound: it excludes gaps between frames, interference,
    and frames the capture missed. Where APs advertise their own measurement,
    ``ap_reported_utilization_percent`` gives the highest one for comparison.
    Airtime of Wi-Fi 6 and newer frames is estimated from length and data rate
    and counted in ``frames_with_estimated_airtime``. Frames captured without a
    data rate have no airtime.

    Args:
        capture_id: ID of a currently loaded capture.
        limit: Maximum networks and transmitters listed per channel, 1 to 1000.

    Returns:
        Channels ordered by airtime, each with utilization, airtime split, top
        networks and transmitters, plus findings with Wireshark display filters
        and the thresholds applied.
    """
    return container().airtime.analyze(capture_id, limit)
