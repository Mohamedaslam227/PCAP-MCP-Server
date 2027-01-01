"""Find every roam between access points, and say which were slow, failed, or pointless.

A roam is a client moving from one BSSID to another of the same network. It is
recognised from the (re)association and, when the capture missed that exchange,
from the client's data frames switching BSSID. Each roam's steps are judged by
the same code as ``diagnose_client_connection``.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import sqlite3
from typing import Any

from pcapiq.application.services.connection_service import (
    AUTH_FT,
    AUTH_SAE,
    DISCONNECTS,
    SUBTYPE_REASSOC_REQUEST,
    Attempt,
    advertised_security,
    first_data_frame,
    judge_attempt,
    split_attempts,
)
from pcapiq.application.services.packet_service import normalize_mac
from pcapiq.application.services.wifi_service import (
    SUBTYPE_AUTH,
    band_for,
    evidence_from,
    is_unicast,
    validate_limit,
)
from pcapiq.application.utils.converters import epoch_to_iso
from pcapiq.schemas.findings import Evidence, Finding, sort_findings
from pcapiq.schemas.ports import PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

THRESHOLDS = ("slow_roam_ms", "ping_pong_seconds")
# A plain association this long after the last traffic is a new connection, not a roam.
MAX_ROAM_GAP_SECONDS = 30.0
MIN_PING_PONG_RETURNS = 2

# Ordinary data: not a null frame, not part of a login or key handshake.
USER_DATA = (
    "subtype BETWEEN 32 AND 47 AND subtype & 4 = 0 AND eapol_msg IS NULL AND eap_code IS NULL "
    "AND (protocols IS NULL OR protocols NOT LIKE '%:eapol%')"
)
JOIN_FRAMES = (
    "(wlan.fc.type_subtype <= 0x0003 || wlan.fc.type_subtype == 0x000b || eap.code || "
    "wlan_rsna_eapol.keydes.msgnr)"
)


@dataclass(frozen=True)
class _AccessPoint:
    ssid: str | None = None
    channel: int | None = None
    frequency: int | None = None
    mobility_domain: int | None = None


@dataclass
class _Roam:
    client: str
    source: str
    target: str
    number: int
    time_epoch: float
    outcome: str
    method: str | None = None
    handover_ms: float | None = None
    data_gap_ms: float | None = None
    slowest_step: str | None = None
    failed_step: str | None = None
    problem: str | None = None
    frames: Sequence[sqlite3.Row] = ()


class RoamingService:
    def __init__(
        self,
        repository: CaptureRepository,
        index: PacketIndexProvider,
        thresholds: Mapping[str, float],
    ) -> None:
        self._repository = repository
        self._index = index
        self._thresholds = {name: thresholds[name] for name in THRESHOLDS}

    def analyze(
        self, capture_id: str, client_mac: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        validate_limit(limit)
        only = normalize_mac(client_mac, "client_mac") if client_mac else None
        capture = self._repository.get(capture_id)
        with self._index.get(capture).connect() as db:
            access_points = _access_points(db)
            channels = [
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT channel FROM packets WHERE channel IS NOT NULL ORDER BY channel"
                )
            ]
            attempts = {
                mac: split_attempts(mac, rows) for mac, rows in _join_rows(db, only).items()
            }
            # Read once per AP: it scans all of the AP's beacons.
            security = {
                bssid: advertised_security(db, bssid)
                for bssid in {item.bssid for items in attempts.values() for item in items}
            }
            roams = [
                roam
                for mac, client_attempts in attempts.items()
                for roam in _roams_from_joins(db, mac, client_attempts, access_points, security)
            ]
            roams += _roams_from_data(db, only, attempts, access_points)
        roams.sort(key=lambda roam: roam.number)

        by_client: dict[str, list[_Roam]] = defaultdict(list)
        for roam in roams:
            by_client[roam.client].append(roam)
        findings = [
            finding
            for mac, items in by_client.items()
            for finding in self._findings(mac, items, access_points)
        ]
        ordered = sorted(by_client.items(), key=lambda pair: (-len(pair[1]), pair[0]))
        return {
            "capture_id": capture.capture_id,
            "client_mac": only,
            "roam_count": len(roams),
            "captured_channels": channels,
            "coverage_note": _coverage(channels),
            "clients": [self._summarize(mac, items) for mac, items in ordered[:limit]],
            "roams": [_describe(roam, access_points) for roam in roams[:limit]],
            "truncated": len(roams) > limit or len(ordered) > limit,
            "findings": sort_findings(findings),
            "thresholds_used": dict(self._thresholds),
        }

    def _slow(self, roams: Sequence[_Roam]) -> list[_Roam]:
        limit = self._thresholds["slow_roam_ms"]
        return [roam for roam in roams if (roam.handover_ms or 0) > limit]

    def _summarize(self, mac: str, roams: Sequence[_Roam]) -> dict[str, Any]:
        outcomes = Counter(roam.outcome for roam in roams)
        times = [roam.handover_ms for roam in roams if roam.handover_ms is not None]
        return {
            "client_mac": mac,
            "roams": len(roams),
            "failed": outcomes["failed"],
            "slow": len(self._slow(roams)),
            "average_handover_ms": round(sum(times) / len(times), 1) if times else None,
            "longest_handover_ms": max(times, default=None),
            "bssids": sorted({bssid for roam in roams for bssid in (roam.source, roam.target)}),
        }

    def _findings(
        self, mac: str, roams: Sequence[_Roam], access_points: Mapping[str, _AccessPoint]
    ) -> list[Finding]:
        findings = []
        failed = [roam for roam in roams if roam.outcome == "failed"]
        if failed:
            first = failed[0]
            findings.append(
                Finding(
                    id="ROAM-FAILED",
                    severity="critical",
                    category="roaming",
                    subject=mac,
                    title=(
                        f"{len(failed)} of {len(roams)} roam(s) failed; the first, from "
                        f"{first.source} to {first.target}, failed at {first.failed_step}: "
                        f"{first.problem}"
                    ),
                    confidence="high",
                    metrics={"failed": len(failed), "roams": len(roams)},
                    evidence=_join_evidence(first),
                )
            )
        slow = self._slow(roams)
        if slow:
            slowest = max(slow, key=lambda roam: roam.handover_ms or 0)
            findings.append(
                Finding(
                    id="ROAM-SLOW",
                    severity="warning",
                    category="roaming",
                    subject=mac,
                    title=(
                        f"{len(slow)} of {len(roams)} roam(s) took longer than "
                        f"{self._thresholds['slow_roam_ms']:g} ms, long enough to interrupt a call; "
                        f"the slowest, to {slowest.target}, took {slowest.handover_ms:.0f} ms"
                        f"{_slow_cause(slowest, access_points)}"
                    ),
                    confidence="high",
                    metrics={
                        "slow": len(slow),
                        "roams": len(roams),
                        "longest_handover_ms": slowest.handover_ms,
                        "method": slowest.method,
                    },
                    evidence=_join_evidence(slowest),
                )
            )
        returns = _returns(roams, self._thresholds["ping_pong_seconds"])
        if len(returns) >= MIN_PING_PONG_RETURNS:
            pair = Counter(frozenset((roam.source, roam.target)) for roam in returns)
            first_ap, second_ap = sorted(pair.most_common(1)[0][0])
            numbers = [roam.number for roam in returns[:20]]
            findings.append(
                Finding(
                    id="ROAM-PING-PONG",
                    severity="warning",
                    category="roaming",
                    subject=mac,
                    title=(
                        f"The client went straight back to the AP it had just left {len(returns)} "
                        f"times within {self._thresholds['ping_pong_seconds']:g} s, mostly between "
                        f"{first_ap} and {second_ap}"
                    ),
                    confidence="high",
                    metrics={"returns": len(returns), "roams": len(roams)},
                    evidence=Evidence(
                        display_filter=" || ".join(f"frame.number == {n}" for n in numbers),
                        frame_count=len(numbers),
                        example_frames=tuple(numbers[:5]),
                    ),
                )
            )
        return findings


# ------------------------------------------------------------------- reading the index
def _access_points(db: sqlite3.Connection) -> dict[str, _AccessPoint]:
    """What is known about each BSSID. Association requests name the SSID of a hidden network."""
    return {
        row["bssid"]: _AccessPoint(
            row["ssid"] or None, row["channel"], row["frequency"], row["mobility_domain"]
        )
        for row in db.execute(
            "SELECT bssid, MAX(ssid) AS ssid, MAX(mobility_domain) AS mobility_domain, "
            "MAX(frequency) AS frequency, MAX(channel) AS channel FROM packets "
            "WHERE bssid IS NOT NULL AND (subtype IN (0, 2, 5, 8) OR subtype BETWEEN 32 AND 47) "
            "GROUP BY bssid"
        )
        if is_unicast(row["bssid"])
    }


def _join_rows(db: sqlite3.Connection, only: str | None) -> dict[str, list[sqlite3.Row]]:
    """Each client's connection frames, read in one pass over the index."""
    clients: dict[str, list[sqlite3.Row]] = defaultdict(list)
    rows = db.execute(
        "SELECT number, time_epoch, subtype, ta, ra, bssid, auth_alg, auth_seq, status_code, "
        "reason_code, current_ap, eap_code, eap_type, eapol_msg, NULL AS dhcp_type, "
        "NULL AS dhcp_id, mobility_domain FROM packets WHERE subtype IN (0, 1, 2, 3, ?, ?, ?) "
        "OR eap_code IS NOT NULL OR eapol_msg IS NOT NULL ORDER BY number",
        (SUBTYPE_AUTH, *DISCONNECTS),
    )
    for row in rows:
        client = row["ra"] if row["ta"] == row["bssid"] else row["ta"]
        if is_unicast(client) and is_unicast(row["bssid"]) and only in (None, client):
            clients[client].append(row)
    return clients


def _roams_from_joins(
    db: sqlite3.Connection,
    mac: str,
    attempts: Sequence[Attempt],
    access_points: Mapping[str, _AccessPoint],
    security: Mapping[str | None, tuple[bool | None, set[int], str | None]],
) -> list[_Roam]:
    roams: list[_Roam] = []
    connected: tuple[str, float] | None = None  # the last AP known to have let this client in
    for position, attempt in enumerate(attempts):
        following = attempts[position + 1] if position + 1 < len(attempts) else None
        attempt.first_data = first_data_frame(db, mac, attempt, following)
        advertised = security[attempt.bssid]
        result, _ = judge_attempt(mac, position + 1, attempt, advertised, following is None, 0)
        start = attempt.all_frames()[0]
        joins = attempt.frames["authentication"] or attempt.frames["association"]
        source = _source(db, mac, attempt, start, connected, access_points) if joins else None
        if result["outcome"] == "connected":
            connected = (str(attempt.bssid), attempt.all_frames()[-1]["time_epoch"])
        if source is None:
            continue
        roam = _Roam(
            client=mac,
            source=source,
            target=str(attempt.bssid),
            number=start["number"],
            time_epoch=start["time_epoch"],
            outcome=result["outcome"],
            method=_method(attempt, advertised[0]),
            handover_ms=result["connect_time_ms"],
            slowest_step=result["slowest_step"],
            failed_step=result["failed_step"],
            problem=result["diagnosis"] if result["outcome"] != "connected" else None,
            frames=[row for step in attempt.frames.values() for row in step],
        )
        if roam.outcome == "connected":
            end = following.all_frames()[0]["number"] if following else None
            roam.data_gap_ms = _data_gap(db, roam, end)
        roams.append(roam)
    return roams


def _source(
    db: sqlite3.Connection,
    mac: str,
    attempt: Attempt,
    start: sqlite3.Row,
    connected: tuple[str, float] | None,
    access_points: Mapping[str, _AccessPoint],
) -> str | None:
    """The AP this client is leaving, or None when the attempt is not a roam."""
    association = attempt.frames["association"]
    named = next((row["current_ap"] for row in association if row["current_ap"]), None)
    if named is not None:  # the client says so itself in its reassociation request
        return named if named != attempt.bssid and is_unicast(named) else None
    last = db.execute(
        "SELECT bssid, time_epoch FROM packets WHERE ta = ? AND number < ? "
        "AND subtype BETWEEN 32 AND 47 AND bssid IS NOT NULL ORDER BY number DESC LIMIT 1",
        (mac, start["number"]),
    ).fetchone()
    candidates = [item for item in (tuple(last) if last else None, connected) if item]
    if not candidates:
        return None
    source, seen = max(candidates, key=lambda item: item[1])
    reassociates = any(row["subtype"] == SUBTYPE_REASSOC_REQUEST for row in association)
    if source == attempt.bssid or not _same_network(source, attempt.bssid, access_points):
        return None
    recent = start["time_epoch"] - seen <= MAX_ROAM_GAP_SECONDS
    return source if recent or reassociates else None


def _same_network(
    source: str, target: str | None, access_points: Mapping[str, _AccessPoint]
) -> bool:
    first = access_points.get(source, _AccessPoint())
    second = access_points.get(target or "", _AccessPoint())
    if first.ssid and second.ssid:
        return first.ssid == second.ssid
    return first.mobility_domain is not None and first.mobility_domain == second.mobility_domain


def _roams_from_data(
    db: sqlite3.Connection,
    only: str | None,
    attempts: Mapping[str, Sequence[Attempt]],
    access_points: Mapping[str, _AccessPoint],
) -> list[_Roam]:
    """Clients whose data moved to another AP although the capture missed the handshake."""
    rows = db.execute(
        "SELECT * FROM (SELECT number, time_epoch, ta, bssid, "
        "LAG(bssid) OVER client AS source, LAG(time_epoch) OVER client AS source_time "
        f"FROM packets WHERE ta IS NOT NULL AND bssid IS NOT NULL AND ta != bssid AND {USER_DATA} "
        f"{'AND ta = ? ' if only else ''}WINDOW client AS (PARTITION BY ta ORDER BY number)) "
        "WHERE source != bssid ORDER BY number",
        (only,) if only else (),
    )
    joins = {
        mac: [
            (item.all_frames()[0]["number"], item.bssid)
            for item in items
            if item.frames["authentication"] or item.frames["association"]
        ]
        for mac, items in attempts.items()
    }
    arrived: dict[str, int] = {}
    roams = []
    for row in rows:
        mac, since = row["ta"], arrived.get(row["ta"], 0)
        arrived[mac] = row["number"]
        seen = any(
            since < number < row["number"] and bssid == row["bssid"]
            for number, bssid in joins.get(mac, ())
        )
        if seen or mac in access_points:
            continue
        if _same_network(row["source"], row["bssid"], access_points):
            roams.append(
                _Roam(
                    client=mac,
                    source=row["source"],
                    target=row["bssid"],
                    number=row["number"],
                    time_epoch=row["time_epoch"],
                    outcome="connected",
                    data_gap_ms=round((row["time_epoch"] - row["source_time"]) * 1000, 1),
                )
            )
    return roams


def _data_gap(db: sqlite3.Connection, roam: _Roam, end: int | None) -> float | None:
    """Time between the last data through the old AP and the first through the new one."""
    completed = roam.time_epoch + (roam.handover_ms or 0) / 1000

    def nearest(bssid: str, condition: str, value: float, order: str) -> float | None:
        times = []
        for column in ("ta", "ra"):
            row = db.execute(
                f"SELECT time_epoch FROM packets WHERE {column} = ? AND bssid = ? AND {USER_DATA} "
                f"AND {condition} ORDER BY number {order} LIMIT 1",
                (roam.client, bssid, value),
            ).fetchone()
            times += [row[0]] if row else []
        if not times:
            return None
        return max(times) if order == "DESC" else min(times)

    before = nearest(roam.source, "time_epoch <= ?", completed, "DESC")
    after = nearest(roam.target, "number > ?", roam.number, "ASC")
    if before is None or after is None:
        return None
    if end is not None:
        limit = db.execute("SELECT time_epoch FROM packets WHERE number = ?", (end,)).fetchone()[0]
        if after > limit:
            return None
    return round(max(0.0, after - before) * 1000, 1)


# ------------------------------------------------------------------------- describing
def _method(attempt: Attempt, needs_keys: bool | None) -> str | None:
    algorithms = {row["auth_alg"] for row in attempt.frames["authentication"]}
    keys = bool(attempt.frames["key_handshake"])
    if AUTH_FT in algorithms:
        return "802.11r fast transition"
    if attempt.frames["eap"]:
        return "full 802.1X login"
    if AUTH_SAE in algorithms:
        return "full WPA3 login"
    if keys:
        return "4-way handshake"
    association = attempt.frames["association"]
    if not algorithms and any(
        row["mobility_domain"] is not None and row["current_ap"] for row in association
    ):
        return "802.11r fast transition"  # prepared through the old AP
    return "open association" if needs_keys is False else None


def _slow_cause(roam: _Roam, access_points: Mapping[str, _AccessPoint]) -> str:
    text = f" ({roam.method})" if roam.method else ""
    if roam.method not in ("full 802.1X login", "full WPA3 login"):
        return text
    domains = {
        access_points.get(bssid, _AccessPoint()).mobility_domain
        for bssid in (roam.source, roam.target)
    }
    if None not in domains and len(domains) == 1:
        return f"{text}, although both APs offer 802.11r, which this client did not use"
    return f"{text}; 802.11r or key caching avoids repeating the login"


def _returns(roams: Sequence[_Roam], seconds: float) -> list[_Roam]:
    """Roams that undo the one before."""
    done = [roam for roam in roams if roam.outcome == "connected"]
    return [
        later
        for earlier, later in zip(done, done[1:], strict=False)
        if (later.source, later.target) == (earlier.target, earlier.source)
        and later.time_epoch - earlier.time_epoch <= seconds
    ]


def _join_evidence(roam: _Roam) -> Evidence:
    first, last = roam.frames[0], max(roam.frames, key=lambda row: row["number"])
    return evidence_from(
        f"wlan.addr == {roam.client} && wlan.bssid == {roam.target} && {JOIN_FRAMES} && "
        f"frame.number >= {first['number']} && frame.number <= {last['number']}",
        sorted(roam.frames, key=lambda row: row["number"]),
    )


def _describe(roam: _Roam, access_points: Mapping[str, _AccessPoint]) -> dict[str, Any]:
    source = access_points.get(roam.source, _AccessPoint())
    target = access_points.get(roam.target, _AccessPoint())
    return {
        "time": epoch_to_iso(roam.time_epoch),
        "first_frame": roam.number,
        "client_mac": roam.client,
        "ssid": target.ssid or source.ssid,
        "from": _endpoint(roam.source, source),
        "to": _endpoint(roam.target, target),
        "outcome": roam.outcome,
        "handshake_captured": bool(roam.frames),
        "method": roam.method,
        "handover_ms": roam.handover_ms,
        "data_gap_ms": roam.data_gap_ms,
        "slowest_step": roam.slowest_step,
        "failed_step": roam.failed_step,
        "problem": roam.problem,
    }


def _endpoint(bssid: str, access_point: _AccessPoint) -> dict[str, Any]:
    return {
        "bssid": bssid,
        "channel": access_point.channel,
        "band": band_for(access_point.frequency),
        "supports_80211r": access_point.mobility_domain is not None if access_point.ssid else None,
    }


def _coverage(channels: Sequence[int]) -> str | None:
    if len(channels) != 1:
        return None
    return (
        f"Only channel {channels[0]} was captured. A roam to an AP on another channel is not "
        "visible, so a low count does not mean clients stay put."
    )
