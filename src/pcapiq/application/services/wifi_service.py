"""Wi-Fi discovery: networks (BSSIDs) and clients, with evidence-backed findings.

All counts come from the capture index. Every finding's ``display_filter``
selects exactly the frames counted in ``evidence.frame_count``, so the claim
can be checked in Wireshark.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import sqlite3
from typing import Any

from pcapiq.application.services.address_conflicts import address_conflicts
from pcapiq.application.services.certainty import (
    accepted_silently,
    gave_up,
    last_heard,
    lowest_likely_rate,
    went_unanswered,
)
from pcapiq.application.services.network_security import NetworkSecurity, security_findings
from pcapiq.application.services.packet_service import normalize_mac
from pcapiq.application.utils.converters import epoch_to_iso
from pcapiq.schemas.errors import ValidationError
from pcapiq.schemas.findings import MAX_EXAMPLE_FRAMES, Evidence, Finding, sort_findings
from pcapiq.schemas.ports import PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

BROADCAST = "ff:ff:ff:ff:ff:ff"

SUBTYPE_ASSOC_RESPONSE = 0x01
SUBTYPE_REASSOC_RESPONSE = 0x03
SUBTYPE_PROBE_RESPONSE = 0x05
SUBTYPE_BEACON = 0x08
SUBTYPE_DISASSOC = 0x0A
SUBTYPE_AUTH = 0x0B
SUBTYPE_DEAUTH = 0x0C

AKM_NAMES = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    11: "802.1X-Suite-B",
    12: "802.1X-Suite-B-192",
    13: "FT-802.1X-SHA384",
    16: "FT-FILS-SHA256",
    17: "FT-FILS-SHA384",
    18: "OWE",
    19: "FT-PSK-SHA384",
    20: "PSK-SHA384",
    24: "SAE-EXT-KEY",
    25: "FT-SAE-EXT-KEY",
}
# Key types a client can use for 802.11r fast roaming.
FT_AKMS = frozenset(akm for akm, name in AKM_NAMES.items() if name.startswith("FT-"))

REASON_HANDSHAKE_TIMEOUT = 15
REASON_CODES = {
    1: "Unspecified reason",
    2: "Previous authentication no longer valid",
    3: "Station is leaving (or has left) the BSS",
    4: "Disassociated due to inactivity",
    5: "AP is unable to handle all associated stations",
    6: "Class 2 frame received from nonauthenticated station",
    7: "Class 3 frame received from nonassociated station",
    8: "Station is leaving (or has left) the BSS",
    9: "Station requesting association is not authenticated",
    14: "Message integrity code (MIC) failure",
    15: "4-way handshake timeout",
    16: "Group key handshake timeout",
    23: "IEEE 802.1X authentication failed",
    34: "Poor channel conditions",
}


def security_label(privacy: bool, rsn_akms: set[int], wpa: bool) -> str:
    """Name the security mode from the privacy bit, the RSN AKMs, and any WPA element."""
    if rsn_akms:
        sae = rsn_akms & {8, 9, 24, 25}
        psk = rsn_akms & {2, 4, 6, 19, 20}
        enterprise = rsn_akms & {1, 3, 5, 11, 12, 13}
        if rsn_akms == {18}:
            return "OWE (Enhanced Open)"
        if sae and psk:
            return "WPA2/WPA3-Personal (transition)"
        if sae:
            return "WPA3-Personal (SAE)"
        if 12 in rsn_akms:
            return "WPA3-Enterprise 192-bit"
        if enterprise:
            return "WPA2/WPA3-Enterprise (802.1X)"
        if psk:
            return "WPA2-Personal (PSK)"
        return "RSN (other AKM)"
    if wpa:
        return "WPA (legacy)"
    if privacy:
        return "WEP"
    return "Open"


def describes_security(row: sqlite3.Row) -> bool:
    """False when a beacon was cut, as it was captured, before its security settings."""
    if row["privacy"] is None:
        return False
    return not row["privacy"] or row["cap_len"] is None or row["cap_len"] >= row["len"]


def band_for(frequency: int | None) -> str | None:
    if frequency is None:
        return None
    if 2400 <= frequency < 2500:
        return "2.4 GHz"
    if 4900 <= frequency < 5925:
        return "5 GHz"
    if 5925 <= frequency <= 7125:
        return "6 GHz"
    return None


def is_unicast(mac: str | None) -> bool:
    return bool(mac) and mac != BROADCAST and int(mac[:2], 16) & 1 == 0  # type: ignore[index]


def int_set(value: str | None) -> set[int]:
    return {int(part) for part in value.split(",") if part} if value else set()


def _most_common(counter: Counter[Any]) -> Any:
    return counter.most_common(1)[0][0] if counter else None


def _evidence(
    db: sqlite3.Connection, display_filter: str, where: str, params: tuple[Any, ...]
) -> Evidence:
    rows = db.execute(
        f"SELECT number FROM intact_packets WHERE {where} ORDER BY number", params
    ).fetchall()
    return evidence_from(display_filter, rows)


def evidence_from(display_filter: str, rows: Sequence[sqlite3.Row]) -> Evidence:
    """Evidence from rows already read, in frame order, with ``number`` first."""
    return Evidence(
        display_filter=display_filter,
        frame_count=len(rows),
        example_frames=tuple(row[0] for row in rows[:MAX_EXAMPLE_FRAMES]),
    )


@dataclass
class _ClientEvents:
    """Connection frames that involve one client, in frame order."""

    handshake: list[sqlite3.Row] = field(default_factory=list)
    disconnects: list[sqlite3.Row] = field(default_factory=list)
    failures: list[sqlite3.Row] = field(default_factory=list)


def _handshake_failed(db: sqlite3.Connection, mac: str, events: _ClientEvents) -> bool:
    """False when the client got its keys after all, or the capture stops too soon to tell."""
    last = events.handshake[-1]
    if any(row["reason_code"] == REASON_HANDSHAKE_TIMEOUT for row in events.disconnects):
        return True
    encrypted = db.execute(
        "SELECT 1 FROM intact_packets WHERE ta = ? AND number > ? AND protected = 1 "
        "AND subtype BETWEEN 32 AND 47 LIMIT 1",
        (mac, last["number"]),
    ).fetchone()
    if encrypted is not None:
        return False
    later = [row for row in events.disconnects if row["number"] > last["number"]]
    if later:
        # An encrypted goodbye needs the keys.
        return not later[0]["protected"] and gave_up(
            events.handshake, later[0], by_ap=later[0]["ta"] != mac
        )
    heard = last_heard(db, last["bssid"])
    return went_unanswered(events.handshake, heard) and not accepted_silently(
        events.handshake, heard
    )


UNKNOWN_SECURITY = "Unknown (beacons cut short)"


@dataclass
class _Network:
    bssid: str
    beacon_ssids: Counter[str] = field(default_factory=Counter)
    any_ssids: Counter[str] = field(default_factory=Counter)
    channels: Counter[int] = field(default_factory=Counter)
    frequencies: Counter[int] = field(default_factory=Counter)
    beacon_count: int = 0
    probe_response_count: int = 0
    privacy: bool = False
    describes_security: bool = False
    rsn_akms: set[int] = field(default_factory=set)
    wpa: bool = False
    mfp_capable: bool = False
    mfp_required: bool = False
    fast_transition: bool = False
    station_counts: list[int] = field(default_factory=list)
    channel_utilizations: list[int] = field(default_factory=list)
    beacon_intervals: Counter[int] = field(default_factory=Counter)
    signals: list[int] = field(default_factory=list)
    first_seen: float | None = None
    last_seen: float | None = None


def _mfp_label(network: _Network) -> str | None:
    """Management frame protection (802.11w/PMF); None when the network has no RSN element."""
    if not network.rsn_akms:
        return None
    if network.mfp_required:
        return "required"
    if not network.mfp_capable and not network.describes_security:
        return None
    return "optional" if network.mfp_capable else "none"


def _security_of(network: _Network) -> str | None:
    """None when every beacon was cut short before its security settings."""
    if not (network.describes_security or network.rsn_akms or network.wpa):
        return None
    return security_label(network.privacy, network.rsn_akms, network.wpa)


def _average_signal(network: _Network) -> float | None:
    signals = network.signals
    return round(sum(signals) / len(signals), 1) if signals else None


def _reported_load(network: _Network) -> dict[str, Any] | None:
    """Load the AP advertises in its BSS Load element; None when it sends none."""
    utilizations = [value / 255 * 100 for value in network.channel_utilizations]
    if not utilizations and not network.station_counts:
        return None
    return {
        "maximum_stations": max(network.station_counts, default=None),
        "channel_utilization_percent": {
            "average": round(sum(utilizations) / len(utilizations), 1) if utilizations else None,
            "maximum": round(max(utilizations), 1) if utilizations else None,
        },
    }


class WifiService:
    def __init__(
        self,
        repository: CaptureRepository,
        index: PacketIndexProvider,
        thresholds: Mapping[str, float],
    ) -> None:
        self._repository = repository
        self._index = index
        self._thresholds = thresholds

    # ------------------------------------------------------------------ networks
    def networks(self, capture_id: str, limit: int = 100) -> dict[str, Any]:
        validate_limit(limit)
        capture = self._repository.get(capture_id)
        index = self._index.get(capture)
        low_signal = self._thresholds["low_signal_dbm"]
        flood = self._thresholds["deauth_flood_per_second"]

        with index.connect() as db:
            networks = self._collect_networks(db)
            ordered = sorted(networks.values(), key=lambda item: (-item.beacon_count, item.bssid))
            selected = ordered[:limit]
            findings: list[Finding] = []
            results = []
            for network in selected:
                ssid = _most_common(network.any_ssids)
                hidden = bool(network.beacon_ssids) and not any(network.beacon_ssids)
                security = _security_of(network)
                channel = _most_common(network.channels)
                frequency = _most_common(network.frequencies)
                average_signal = _average_signal(network)
                results.append(
                    {
                        "bssid": network.bssid,
                        "ssid": ssid or None,
                        "hidden_ssid": hidden,
                        "channel": channel,
                        "frequency_mhz": frequency,
                        "band": band_for(frequency),
                        "security": security or UNKNOWN_SECURITY,
                        "akm_suites": [
                            AKM_NAMES.get(akm, f"AKM {akm}") for akm in sorted(network.rsn_akms)
                        ],
                        "management_frame_protection": _mfp_label(network),
                        "fast_transition_80211r": network.fast_transition,
                        "ap_reported_load": _reported_load(network),
                        "beacon_count": network.beacon_count,
                        "probe_response_count": network.probe_response_count,
                        "beacon_interval_tu": _most_common(network.beacon_intervals),
                        "signal_dbm": {
                            "average": average_signal,
                            "minimum": min(network.signals) if network.signals else None,
                            "maximum": max(network.signals) if network.signals else None,
                            "samples": len(network.signals),
                        },
                        "first_seen": epoch_to_iso(network.first_seen),
                        "last_seen": epoch_to_iso(network.last_seen),
                    }
                )
                findings.extend(
                    self._network_findings(
                        db, network, ssid, hidden, security, average_signal, low_signal
                    )
                )
            findings.extend(
                security_findings(
                    db,
                    [
                        NetworkSecurity(
                            bssid=network.bssid,
                            ssid=_most_common(network.any_ssids),
                            security=_security_of(network),
                            management_frame_protection=_mfp_label(network),
                            average_signal=_average_signal(network),
                        )
                        for network in ordered
                    ],
                    flood,
                )
            )

        return {
            "capture_id": capture.capture_id,
            "network_count": len(results),
            "total_networks": len(networks),
            "truncated": len(networks) > limit,
            "networks": results,
            "findings": sort_findings(findings, index.damaged_frames),
            "thresholds_used": {"low_signal_dbm": low_signal, "deauth_flood_per_second": flood},
        }

    def _collect_networks(self, db: sqlite3.Connection) -> dict[str, _Network]:
        networks: dict[str, _Network] = {}
        rows = db.execute(
            "SELECT len, cap_len, time_epoch, subtype, bssid, ssid, channel, ds_channel, frequency, signal_dbm, "
            "privacy, rsn_akms, wpa_version, mfp_capable, mfp_required, mobility_domain, "
            "bss_station_count, bss_channel_utilization, beacon_interval FROM intact_packets "
            "WHERE subtype IN (?, ?) AND bssid IS NOT NULL",
            (SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE),
        )
        for row in rows:
            bssid = row["bssid"]
            if not is_unicast(bssid):
                continue
            network = networks.setdefault(bssid, _Network(bssid))
            if row["subtype"] == SUBTYPE_BEACON:
                network.beacon_count += 1
                if row["ssid"] is not None:
                    network.beacon_ssids[row["ssid"]] += 1
                if row["signal_dbm"] is not None:
                    network.signals.append(row["signal_dbm"])
                if row["beacon_interval"] is not None:
                    network.beacon_intervals[row["beacon_interval"]] += 1
            else:
                network.probe_response_count += 1
            if row["ssid"]:
                network.any_ssids[row["ssid"]] += 1
            channel = row["ds_channel"] or row["channel"]
            if channel is not None:
                network.channels[channel] += 1
            if row["frequency"] is not None:
                network.frequencies[row["frequency"]] += 1
            network.privacy = network.privacy or bool(row["privacy"])
            network.describes_security = network.describes_security or describes_security(row)
            network.rsn_akms |= int_set(row["rsn_akms"])
            network.wpa |= row["wpa_version"] is not None
            network.mfp_capable = network.mfp_capable or bool(row["mfp_capable"])
            network.mfp_required = network.mfp_required or bool(row["mfp_required"])
            network.fast_transition = network.fast_transition or row["mobility_domain"] is not None
            if row["bss_station_count"] is not None:
                network.station_counts.append(row["bss_station_count"])
            if row["bss_channel_utilization"] is not None:
                network.channel_utilizations.append(row["bss_channel_utilization"])
            timestamp = row["time_epoch"]
            if timestamp is not None:
                network.first_seen = (
                    timestamp if network.first_seen is None else min(network.first_seen, timestamp)
                )
                network.last_seen = (
                    timestamp if network.last_seen is None else max(network.last_seen, timestamp)
                )
        return networks

    def _network_findings(
        self,
        db: sqlite3.Connection,
        network: _Network,
        ssid: str | None,
        hidden: bool,
        security: str | None,
        average_signal: float | None,
        low_signal: float,
    ) -> list[Finding]:
        bssid = network.bssid
        label = f"'{ssid}' ({bssid})" if ssid else bssid
        beacon_filter = f"wlan.bssid == {bssid} && wlan.fc.type_subtype == 0x0008"
        beacon_where = "bssid = ? AND subtype = ?"
        beacon_params = (bssid, SUBTYPE_BEACON)
        findings: list[Finding] = []

        if network.beacon_count and security == "Open":
            findings.append(
                Finding(
                    id="SEC-OPEN-NETWORK",
                    severity="warning",
                    category="security",
                    subject=bssid,
                    title=f"{label} is an open network: traffic is not encrypted",
                    confidence="high",
                    evidence=_evidence(db, beacon_filter, beacon_where, beacon_params),
                )
            )
        if network.beacon_count and security == "WEP":
            findings.append(
                Finding(
                    id="SEC-WEP",
                    severity="critical",
                    category="security",
                    subject=bssid,
                    title=f"{label} uses WEP, which can be cracked in minutes",
                    confidence="high",
                    evidence=_evidence(db, beacon_filter, beacon_where, beacon_params),
                )
            )
        if hidden:
            # Hidden means every beacon carries an empty SSID, so the beacon filter is exact.
            findings.append(
                Finding(
                    id="CFG-HIDDEN-SSID",
                    severity="info",
                    category="configuration",
                    subject=bssid,
                    title=(
                        f"{bssid} broadcasts a hidden SSID"
                        + (f"; probe responses reveal it as '{ssid}'" if ssid else "")
                    ),
                    confidence="high",
                    evidence=_evidence(db, beacon_filter, beacon_where, beacon_params),
                )
            )
        if (
            network.beacon_count
            and network.fast_transition
            and network.describes_security
            and network.rsn_akms
            and not network.rsn_akms & FT_AKMS
        ):
            offered = ", ".join(AKM_NAMES.get(akm, str(akm)) for akm in sorted(network.rsn_akms))
            findings.append(
                Finding(
                    id="CFG-FT-WITHOUT-KEY-TYPE",
                    severity="info",
                    category="configuration",
                    subject=bssid,
                    title=(
                        f"{label} advertises 802.11r fast roaming, but no key type that allows it "
                        f"(only {offered}), so most clients log in again at every roam. Some "
                        "Cisco networks do this on purpose (adaptive 802.11r)"
                    ),
                    confidence="high",
                    metrics={"akm_suites": sorted(network.rsn_akms)},
                    evidence=_evidence(db, beacon_filter, beacon_where, beacon_params),
                )
            )
        if average_signal is not None and average_signal < low_signal:
            findings.append(
                Finding(
                    id="RF-WEAK-AP-SIGNAL",
                    severity="info",
                    category="rf",
                    subject=bssid,
                    title=(
                        f"{label} beacons are received at {average_signal} dBm on average "
                        f"at the capture point (below {low_signal:g} dBm)"
                    ),
                    confidence="high",
                    metrics={"average_signal_dbm": average_signal},
                    evidence=_evidence(
                        db,
                        f"{beacon_filter} && wlan_radio.signal_dbm < {low_signal:g}",
                        "bssid = ? AND subtype = ? AND signal_dbm < ?",
                        (bssid, SUBTYPE_BEACON, low_signal),
                    ),
                )
            )
        return findings

    # ------------------------------------------------------------------- clients
    def clients(self, capture_id: str, bssid: str = "", limit: int = 100) -> dict[str, Any]:
        validate_limit(limit)
        bssid_filter = normalize_mac(bssid, "bssid") if bssid.strip() else None
        capture = self._repository.get(capture_id)
        index = self._index.get(capture)
        thresholds = {
            name: self._thresholds[name]
            for name in (
                "low_signal_dbm",
                "very_low_signal_dbm",
                "high_retry_rate",
                "very_high_retry_rate",
                "min_frames_for_rates",
            )
        }

        with index.connect() as db:
            bssids = {
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT bssid FROM intact_packets WHERE bssid IS NOT NULL"
                )
                if is_unicast(row[0])
            }
            ssid_by_bssid = self._ssid_by_bssid(db)
            candidates = self._client_rows(db, bssids)
            associations = self._associations(db, candidates)
            received = self._received_counts(db)
            events = self._client_events(db, candidates)

            entries = []
            for mac, row in candidates.items():
                associated = associations.get(mac)
                if bssid_filter and associated != bssid_filter:
                    continue
                entries.append((mac, row, associated))
            entries.sort(key=lambda item: (-item[1]["tx_frames"], item[0]))
            total = len(entries)

            clients = []
            findings: list[Finding] = []
            for mac, row, associated in entries[:limit]:
                client, client_findings = self._describe_client(
                    db,
                    mac,
                    row,
                    associated,
                    ssid_by_bssid.get(associated or ""),
                    received.get(mac, 0),
                    events.get(mac) or _ClientEvents(),
                    thresholds,
                )
                clients.append(client)
                findings.extend(client_findings)
            findings.extend(
                address_conflicts(db, {mac for mac, _, _ in entries} if bssid_filter else None)
            )

        return {
            "capture_id": capture.capture_id,
            "bssid_filter": bssid_filter,
            "client_count": len(clients),
            "total_clients": total,
            "truncated": total > limit,
            "clients": clients,
            "findings": sort_findings(findings, index.damaged_frames),
            "thresholds_used": thresholds,
        }

    @staticmethod
    def _ssid_by_bssid(db: sqlite3.Connection) -> dict[str, str]:
        counts: dict[str, Counter[str]] = {}
        for bssid, ssid in db.execute(
            "SELECT bssid, ssid FROM intact_packets WHERE subtype IN (?, ?) AND ssid IS NOT NULL AND ssid != ''",
            (SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE),
        ):
            counts.setdefault(bssid, Counter())[ssid] += 1
        return {bssid: counter.most_common(1)[0][0] for bssid, counter in counts.items()}

    @staticmethod
    def _client_rows(db: sqlite3.Connection, bssids: set[str]) -> dict[str, sqlite3.Row]:
        rows = db.execute(
            "SELECT ta AS mac, COUNT(*) AS tx_frames, COALESCE(SUM(len), 0) AS tx_bytes, "
            "MIN(time_epoch) AS first_seen, MAX(time_epoch) AS last_seen, "
            "SUM(CASE WHEN subtype BETWEEN 32 AND 47 THEN 1 ELSE 0 END) AS data_frames, "
            "SUM(CASE WHEN subtype BETWEEN 32 AND 47 AND retry = 1 THEN 1 ELSE 0 END) AS data_retries, "
            "AVG(signal_dbm) AS signal_avg, MIN(signal_dbm) AS signal_min, "
            "MAX(signal_dbm) AS signal_max, COUNT(signal_dbm) AS signal_samples "
            "FROM intact_packets WHERE ta IS NOT NULL GROUP BY ta"
        )
        return {
            row["mac"]: row for row in rows if is_unicast(row["mac"]) and row["mac"] not in bssids
        }

    @staticmethod
    def _associations(
        db: sqlite3.Connection, candidates: Mapping[str, sqlite3.Row]
    ) -> dict[str, str]:
        counts: dict[str, Counter[str]] = {}
        for mac, bssid, frames in db.execute(
            "SELECT ta, bssid, COUNT(*) FROM intact_packets WHERE ta IS NOT NULL AND bssid IS NOT NULL "
            "AND bssid != ? GROUP BY ta, bssid",
            (BROADCAST,),
        ):
            if mac in candidates and is_unicast(bssid):
                counts.setdefault(mac, Counter())[bssid] += frames
        return {mac: counter.most_common(1)[0][0] for mac, counter in counts.items()}

    @staticmethod
    def _received_counts(db: sqlite3.Connection) -> dict[str, int]:
        return dict(
            db.execute(
                "SELECT ra, COUNT(*) FROM intact_packets WHERE ra IS NOT NULL GROUP BY ra"
            ).fetchall()
        )

    @staticmethod
    def _client_events(
        db: sqlite3.Connection, candidates: Mapping[str, sqlite3.Row]
    ) -> dict[str, _ClientEvents]:
        """Read every connection frame once and group it by the clients involved.

        Querying per client would scan the whole index for each one.
        """
        disconnect_types = (SUBTYPE_DEAUTH, SUBTYPE_DISASSOC)
        response_types = (SUBTYPE_AUTH, SUBTYPE_ASSOC_RESPONSE, SUBTYPE_REASSOC_RESPONSE)
        events: dict[str, _ClientEvents] = {}
        rows = db.execute(
            "SELECT number, time_epoch, subtype, reason_code, status_code, eapol_msg, ta, ra, sa, "
            "da, bssid, protected, seq, auth_seq, eap_code, dhcp_type "
            "FROM intact_packets WHERE eapol_msg IS NOT NULL OR subtype IN (?, ?) "
            "OR (subtype IN (?, ?, ?) AND status_code != 0) ORDER BY number",
            (*disconnect_types, *response_types),
        )
        for row in rows:
            for mac in {row["ta"], row["ra"], row["sa"], row["da"]}:
                if mac not in candidates:
                    continue
                client = events.setdefault(mac, _ClientEvents())
                if row["eapol_msg"] is not None:
                    client.handshake.append(row)
                if row["subtype"] in disconnect_types:
                    client.disconnects.append(row)
                elif row["subtype"] in response_types and row["status_code"]:
                    client.failures.append(row)
        return events

    def _describe_client(
        self,
        db: sqlite3.Connection,
        mac: str,
        row: sqlite3.Row,
        associated: str | None,
        ssid: str | None,
        rx_frames: int,
        events: _ClientEvents,
        thresholds: Mapping[str, float],
    ) -> tuple[dict[str, Any], list[Finding]]:
        handshake = sorted({item["eapol_msg"] for item in events.handshake})

        data_frames = row["data_frames"] or 0
        retry_rate = round(row["data_retries"] / data_frames, 4) if data_frames else None
        retry_at_least = (
            round(lowest_likely_rate(row["data_retries"] / data_frames, data_frames), 4)
            if data_frames
            else None
        )
        signal_avg = round(row["signal_avg"], 1) if row["signal_avg"] is not None else None
        disconnects = [
            {
                "frame": item["number"],
                "type": "deauthentication"
                if item["subtype"] == SUBTYPE_DEAUTH
                else "disassociation",
                "sent_by": "client" if item["ta"] == mac else "ap",
                "reason_code": item["reason_code"],
                "reason": REASON_CODES.get(item["reason_code"] or -1),
            }
            for item in events.disconnects
        ]
        client = {
            "mac": mac,
            "associated_bssid": associated,
            "ssid": ssid,
            "tx_frames": row["tx_frames"],
            "rx_frames": rx_frames,
            "tx_bytes": row["tx_bytes"],
            "data_frames": data_frames,
            "retry_rate": retry_rate,
            "retry_rate_at_least": retry_at_least,
            "signal_dbm": {
                "average": signal_avg,
                "minimum": row["signal_min"],
                "maximum": row["signal_max"],
                "samples": row["signal_samples"],
            },
            "handshake_messages_seen": handshake,
            "disconnects": disconnects,
            "first_seen": epoch_to_iso(row["first_seen"]),
            "last_seen": epoch_to_iso(row["last_seen"]),
        }

        findings: list[Finding] = []
        minimum = thresholds["min_frames_for_rates"]
        low, very_low = thresholds["low_signal_dbm"], thresholds["very_low_signal_dbm"]
        if signal_avg is not None and row["signal_samples"] >= minimum and signal_avg < low:
            findings.append(
                Finding(
                    id="RF-LOW-CLIENT-SIGNAL",
                    severity="critical" if signal_avg < very_low else "warning",
                    category="rf",
                    subject=mac,
                    title=(
                        f"Client {mac} is received at {signal_avg} dBm on average "
                        f"(below {low:g} dBm)"
                    ),
                    confidence="high",
                    metrics={"average_signal_dbm": signal_avg, "samples": row["signal_samples"]},
                    evidence=_evidence(
                        db,
                        f"wlan.ta == {mac} && wlan_radio.signal_dbm < {low:g}",
                        "ta = ? AND signal_dbm < ?",
                        (mac, low),
                    ),
                )
            )

        high, very_high = thresholds["high_retry_rate"], thresholds["very_high_retry_rate"]
        # A few retries in a short capture are chance, so the rate must surely exceed the limit.
        if retry_at_least is not None and data_frames >= minimum and retry_at_least > high:
            findings.append(
                Finding(
                    id="MAC-HIGH-RETRY",
                    severity="critical" if retry_at_least > very_high else "warning",
                    category="mac",
                    subject=mac,
                    title=(
                        f"Client {mac} retransmits {retry_rate:.0%} of its data frames "
                        f"(threshold {high:.0%})"
                    ),
                    confidence="high",
                    metrics={
                        "retry_rate": retry_rate,
                        "retry_rate_at_least": retry_at_least,
                        "data_frames": data_frames,
                    },
                    evidence=_evidence(
                        db,
                        f"wlan.ta == {mac} && wlan.fc.type == 2 && wlan.fc.retry == 1",
                        "ta = ? AND subtype BETWEEN 32 AND 47 AND retry = 1",
                        (mac,),
                    ),
                )
            )

        if handshake and 4 not in handshake and _handshake_failed(db, mac, events):
            timeout = any(
                item["reason_code"] == REASON_HANDSHAKE_TIMEOUT for item in events.disconnects
            )
            findings.append(
                Finding(
                    id="SEC-HANDSHAKE-INCOMPLETE",
                    severity="warning",
                    category="security",
                    subject=mac,
                    title=(
                        f"Client {mac} did not complete the 4-way handshake "
                        f"(messages seen: {', '.join(f'M{number}' for number in handshake)})"
                        + (
                            "; the AP sent reason 15 (4-way handshake timeout), which usually "
                            "means a wrong passphrase"
                            if timeout
                            else ""
                        )
                    ),
                    confidence="high" if timeout else "heuristic",
                    metrics={"messages_seen": handshake},
                    evidence=evidence_from(
                        f"wlan_rsna_eapol.keydes.msgnr && wlan.addr == {mac}", events.handshake
                    ),
                )
            )

        if disconnects:
            reasons = sorted(
                {item["reason_code"] for item in disconnects if item["reason_code"] is not None}
            )
            reason_text = (
                "reason code(s) "
                + ", ".join(
                    f"{code} ({REASON_CODES.get(code, 'see IEEE 802.11 table 9-49')})"
                    for code in reasons
                )
                if reasons
                else "the reason is encrypted or was not captured"
            )
            findings.append(
                Finding(
                    id="CONN-DISCONNECT",
                    severity="warning"
                    if any(item["sent_by"] == "ap" for item in disconnects)
                    else "info",
                    category="connectivity",
                    subject=mac,
                    title=f"Client {mac} was disconnected {len(disconnects)} time(s); {reason_text}",
                    confidence="exact",
                    metrics={"reason_codes": reasons},
                    evidence=evidence_from(
                        f"(wlan.fc.type_subtype == 0x000c || wlan.fc.type_subtype == 0x000a) && wlan.addr == {mac}",
                        events.disconnects,
                    ),
                )
            )

        if events.failures:
            findings.append(
                Finding(
                    id="CONN-AUTH-ASSOC-FAILURE",
                    severity="warning",
                    category="connectivity",
                    subject=mac,
                    title=(
                        f"Client {mac} received {len(events.failures)} failed authentication/association "
                        f"response(s); status code(s) "
                        + ", ".join(
                            str(code)
                            for code in sorted({item["status_code"] for item in events.failures})
                        )
                    ),
                    confidence="exact",
                    evidence=evidence_from(
                        "(wlan.fc.type_subtype == 0x000b || wlan.fc.type_subtype == 0x0001 || "
                        f"wlan.fc.type_subtype == 0x0003) && wlan.fixed.status_code != 0 && wlan.addr == {mac}",
                        events.failures,
                    ),
                )
            )
        return client, findings


def validate_limit(limit: int) -> None:
    if limit < 1 or limit > 1000:
        raise ValidationError("limit must be between 1 and 1000")
