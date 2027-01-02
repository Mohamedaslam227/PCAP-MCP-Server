"""Security findings that need more than one network or frame to see.

Deauthentication floods, one SSID offered with different security, readable data
on a protected network, and networks whose management frames can be forged. ``WifiService.networks`` runs them over
every network in the capture, not only the ones it lists.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
import sqlite3

from pcapiq.schemas.findings import MAX_EXAMPLE_FRAMES, Evidence, Finding, Severity

UNENCRYPTED = frozenset({"Open", "WEP"})
# Modes commonly mixed on purpose while a network moves from WPA2 to WPA3.
PERSONAL = frozenset(
    {"WPA2-Personal (PSK)", "WPA2/WPA3-Personal (transition)", "WPA3-Personal (SAE)"}
)
# A forged frame rarely arrives as strong as the AP's own. Small differences are normal.
SPOOFED_SIGNAL_DIFFERENCE_DB = 15
MIN_SIGNAL_SAMPLES = 5
# Ordinary traffic that could be read. Login frames (EAPOL) are never encrypted at first.
READABLE_DATA = (
    "subtype BETWEEN 32 AND 47 AND protected = 0 AND (protocols || ':' LIKE '%:ip:%' "
    "OR protocols || ':' LIKE '%:ipv6:%' OR protocols || ':' LIKE '%:arp:%')"
)
MAX_BSSIDS_IN_FILTER = 20
MAX_NAMES = 5


@dataclass(frozen=True)
class NetworkSecurity:
    bssid: str
    ssid: str | None
    security: str | None  # None when the capture does not show it
    management_frame_protection: str | None
    average_signal: float | None


def security_findings(
    db: sqlite3.Connection, networks: Sequence[NetworkSecurity], floods_per_second: float
) -> list[Finding]:
    by_ssid: dict[str, list[NetworkSecurity]] = defaultdict(list)
    for network in networks:
        if network.ssid and network.security:
            by_ssid[network.ssid].append(network)
    return [
        *_deauth_floods(db, {item.bssid: item for item in networks}, floods_per_second),
        *(finding for ssid, items in by_ssid.items() for finding in _mixed(db, ssid, items)),
        *_readable_data(db, {item.bssid: item for item in networks}),
        *_unprotected(db, networks),
    ]


def _deauth_floods(
    db: sqlite3.Connection, networks: dict[str, NetworkSecurity], limit: float
) -> list[Finding]:
    frames: dict[str, list[sqlite3.Row]] = defaultdict(list)
    # Encrypted frames (802.11w) cannot be forged, and retries repeat an earlier frame.
    for row in db.execute(
        "SELECT number, time_epoch, bssid, ta, ra, signal_dbm FROM intact_packets "
        "WHERE subtype IN (10, 12) AND protected = 0 AND retry = 0 AND bssid IS NOT NULL "
        "ORDER BY number"
    ):
        frames[row["bssid"]].append(row)

    findings = []
    for bssid, rows in frames.items():
        peak = _most_within_a_second([row["time_epoch"] for row in rows])
        if peak <= limit:
            continue
        network = networks.get(bssid)
        label = f"'{network.ssid}' ({bssid})" if network and network.ssid else bssid
        signals = [
            row["signal_dbm"]
            for row in rows
            if row["ta"] == bssid and row["signal_dbm"] is not None
        ]
        difference = None
        if network and network.average_signal is not None and len(signals) >= MIN_SIGNAL_SAMPLES:
            difference = round(sum(signals) / len(signals) - network.average_signal, 1)
        spoofed = difference is not None and abs(difference) >= SPOOFED_SIGNAL_DIFFERENCE_DB
        title = (
            f"{len(rows)} deauthentication or disassociation frames in the name of {label}, up to "
            f"{peak} within one second (threshold {limit:g})"
        )
        if spoofed:
            stronger = "stronger" if (difference or 0) > 0 else "weaker"
            title += (
                f"; they arrive {abs(difference or 0):.0f} dB {stronger} than the AP's beacons, so "
                "another device is probably forging them"
            )
        else:
            title += "; this is a deauthentication attack, or an AP removing all its clients"
        if network and network.management_frame_protection in (None, "none"):
            title += (
                ". The network has no management frame protection (802.11w) to stop forged ones"
            )
        findings.append(
            Finding(
                id="SEC-DEAUTH-FLOOD",
                severity="critical" if spoofed else "warning",
                category="security",
                subject=bssid,
                title=title,
                confidence="high" if spoofed else "heuristic",
                metrics={
                    "frames": len(rows),
                    "most_within_one_second": peak,
                    "signal_difference_db": difference,
                    "receivers": len({row["ra"] for row in rows}),
                },
                evidence=Evidence(
                    display_filter=(
                        f"wlan.bssid == {bssid} && (wlan.fc.type_subtype == 0x000c || "
                        "wlan.fc.type_subtype == 0x000a) && wlan.fc.protected == 0 && "
                        "wlan.fc.retry == 0"
                    ),
                    frame_count=len(rows),
                    example_frames=tuple(row["number"] for row in rows[:MAX_EXAMPLE_FRAMES]),
                ),
            )
        )
    return findings


def _most_within_a_second(times: Sequence[float]) -> int:
    ordered = sorted(times)
    most = start = 0
    for end, moment in enumerate(ordered):
        while moment - ordered[start] > 1.0:
            start += 1
        most = max(most, end - start + 1)
    return most


def _mixed(db: sqlite3.Connection, ssid: str, networks: Sequence[NetworkSecurity]) -> list[Finding]:
    modes: dict[str, list[NetworkSecurity]] = defaultdict(list)
    for network in networks:
        modes[network.security or ""].append(network)
    if len(modes) < 2:
        return []
    exposed = [item for mode in modes if mode in UNENCRYPTED for item in modes[mode]]
    summary = ", ".join(f"{mode} on {len(items)} AP(s)" for mode, items in sorted(modes.items()))
    title = f"'{ssid}' is offered with different security: {summary}"
    if exposed and len(exposed) < len(networks):
        # Show the APs without encryption: they are the misconfigured or rogue ones.
        suspects = exposed
        severity: Severity = "critical"
        title += (
            "; the unencrypted AP is misconfigured or a rogue copy, and clients may join it "
            "without noticing"
        )
    else:
        suspects = min(modes.values(), key=lambda items: (len(items), items[0].bssid))
        severity = "info" if set(modes) <= PERSONAL else "warning"
        title += "; clients may fail or behave differently when they move between these APs"
    return [
        Finding(
            id="SEC-MIXED-SECURITY",
            severity=severity,
            category="security",
            subject=ssid,
            title=title,
            confidence="high",
            metrics={"access_points": {mode: len(items) for mode, items in sorted(modes.items())}},
            evidence=_advertisements(db, suspects),
        )
    ]


def _readable_data(db: sqlite3.Connection, networks: dict[str, NetworkSecurity]) -> list[Finding]:
    """Data sent in the clear although the network says it is encrypted."""
    findings = []
    for bssid, frames, senders in db.execute(
        f"SELECT bssid, COUNT(*), COUNT(DISTINCT ta) FROM intact_packets WHERE {READABLE_DATA} "
        "AND bssid IS NOT NULL GROUP BY bssid ORDER BY bssid"
    ).fetchall():
        network = networks.get(bssid)
        if network is None or network.security in (None, "Open"):
            continue
        label = f"'{network.ssid}' ({bssid})" if network.ssid else bssid
        examples = db.execute(
            f"SELECT number FROM intact_packets WHERE bssid = ? AND {READABLE_DATA} "
            f"ORDER BY number LIMIT {MAX_EXAMPLE_FRAMES}",
            (bssid,),
        )
        findings.append(
            Finding(
                id="SEC-UNENCRYPTED-DATA",
                severity="critical",
                category="security",
                subject=bssid,
                title=(
                    f"{frames} data frame(s) from {senders} device(s) on {label} are not encrypted, "
                    f"although the network advertises {network.security}; anyone nearby can read "
                    "them"
                ),
                confidence="high",
                metrics={"frames": frames, "senders": senders},
                evidence=Evidence(
                    display_filter=(
                        f"wlan.bssid == {bssid} && wlan.fc.type == 2 && wlan.fc.protected == 0 && "
                        "(ip || ipv6 || arp)"
                    ),
                    frame_count=frames,
                    example_frames=tuple(row[0] for row in examples),
                ),
            )
        )
    return findings


def _unprotected(db: sqlite3.Connection, networks: Sequence[NetworkSecurity]) -> list[Finding]:
    """One finding for the whole capture: this is common, so one per network would be noise."""
    exposed = [item for item in networks if item.management_frame_protection == "none"]
    if not exposed:
        return []
    names = sorted({f"'{item.ssid}'" if item.ssid else item.bssid for item in exposed})
    listed = ", ".join(names[:MAX_NAMES]) + (
        f", and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else ""
    )
    return [
        Finding(
            id="SEC-NO-PMF",
            severity="info",
            category="security",
            subject=exposed[0].bssid if len(exposed) == 1 else f"{len(exposed)} access points",
            title=(
                f"{len(exposed)} AP(s) offer no management frame protection (802.11w), so anyone "
                f"nearby can forge frames that disconnect their clients: {listed}"
            ),
            confidence="high",
            metrics={"access_points": len(exposed)},
            evidence=_advertisements(db, exposed),
        )
    ]


def _advertisements(db: sqlite3.Connection, networks: Sequence[NetworkSecurity]) -> Evidence:
    """Beacons and probe responses of these APs (the first 20, to keep the filter usable)."""
    bssids = sorted(item.bssid for item in networks)[:MAX_BSSIDS_IN_FILTER]
    numbers = [
        row[0]
        for row in db.execute(
            f"SELECT number FROM intact_packets WHERE subtype IN (5, 8) AND bssid IN "
            f"({', '.join('?' * len(bssids))}) ORDER BY number",
            bssids,
        )
    ]
    who = " || ".join(f"wlan.bssid == {bssid}" for bssid in bssids)
    return Evidence(
        display_filter=(
            f"(wlan.fc.type_subtype == 0x0008 || wlan.fc.type_subtype == 0x0005) && ({who})"
        ),
        frame_count=len(numbers),
        example_frames=tuple(numbers[:MAX_EXAMPLE_FRAMES]),
    )
