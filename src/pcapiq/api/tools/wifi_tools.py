"""Wi-Fi discovery and diagnosis MCP tools."""

from typing import Any

from pcapiq.bootstrap import container


def diagnose_capture(capture_id: str, limit: int = 20) -> dict[str, Any]:
    """Find what is wrong in a Wi-Fi capture: every check in one call, worst problem first.

    Use this first for open questions such as "what is wrong?" or "why is the
    Wi-Fi bad?". It checks every client's connection attempts, roams, signal, and
    retries, every channel's airtime, and every network's security. Findings with
    the same cause are grouped into one problem, with the clients or APs affected.

    Each problem has evidence (a Wireshark display filter for one example) and a
    ``next_step``: the tool and arguments that explain it. ``limits`` says what
    this capture cannot show, for example roams to channels that were not captured.

    Args:
        capture_id: ID of a currently loaded capture.
        limit: Maximum problems returned, 1 to 1000.

    Returns:
        A one-sentence verdict, what was checked, the ranked problems, and limits.
    """
    return container().triage.diagnose(capture_id, limit)


def get_wifi_networks(capture_id: str, limit: int = 100) -> dict[str, Any]:
    """Discover Wi-Fi networks (one entry per BSSID) from beacons and probe responses.

    Reports SSID (including hidden SSIDs revealed by probe responses), channel,
    frequency, band, security mode from the RSN/WPA elements (unknown when the
    capture cut the beacons short), management frame protection (802.11w/PMF),
    802.11r fast roaming support, beacon interval, and beacon signal strength
    at the capture point. When the AP advertises a BSS Load element,
    ``ap_reported_load`` gives its own station count and channel utilization;
    otherwise it is null. Findings flag open, WEP, hidden, and weakly received
    networks, data sent unencrypted on a protected network, and 802.11r offered
    without a key type for it; each finding includes a Wireshark display filter
    matching exactly ``evidence.frame_count`` frames. The first call on a
    capture builds a packet index; later calls reuse it.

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
    example a wrong passphrase), disconnects, failed authentication or
    association, and two devices using one IP address, each with a Wireshark
    display filter and example frames. ``retry_rate_at_least`` is the lowest
    retry rate the captured frames allow with 95% confidence; only that is
    compared with the threshold, so a few retries in a short capture raise no
    alarm. IP addresses are visible on open networks and after
    ``set_decryption_keys``.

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


def analyze_roaming(
    capture_id: str, client_mac: str | None = None, limit: int = 50
) -> dict[str, Any]:
    """Find every roam between access points and say which were slow or failed.

    Use this when calls drop or connections stall while people move around. A roam
    is a client moving to another AP of the same network. Each one reports the
    APs and channels, how the client authenticated (802.11r, full 802.1X login,
    4-way handshake), how long the handover took, and the gap in its data.
    Findings flag failed roams, roams slow enough to interrupt a call, and
    clients that bounce between two APs.

    ``data_gap_ms`` includes any time the client had nothing to send. Roams to a
    channel that was not captured are not visible; see ``coverage_note``. For the
    step-by-step view of one client use ``diagnose_client_connection``.

    Args:
        capture_id: ID of a currently loaded capture.
        client_mac: Only this client. All clients when omitted.
        limit: Maximum roams and clients listed, 1 to 1000. Findings cover all roams.

    Returns:
        Roams in time order, a summary per client, and findings with Wireshark
        display filters and the thresholds applied.
    """
    return container().roaming.analyze(capture_id, client_mac, limit)
