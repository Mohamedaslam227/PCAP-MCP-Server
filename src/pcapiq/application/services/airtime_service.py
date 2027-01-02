"""Who uses each channel's airtime, and what wastes it.

Airtime is the time a frame occupies the channel (preamble plus payload at its
data rate), which TShark computes for every frame whose rate was captured. It
explains slow Wi-Fi that signal strength does not: one client at a low rate can
take more airtime than all the others together.

TShark computes no duration for Wi-Fi 6 and newer frames. For those the payload
time is estimated from the frame's length and data rate. The estimate leaves out
the preamble, which aggregated frames share.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
import sqlite3
from typing import Any

from pcapiq.application.services.certainty import lowest_likely_rate
from pcapiq.application.services.wifi_service import (
    SUBTYPE_BEACON,
    SUBTYPE_PROBE_RESPONSE,
    band_for,
    evidence_from,
    is_unicast,
    validate_limit,
)
from pcapiq.schemas.findings import Confidence, Evidence, Finding, sort_findings
from pcapiq.schemas.ports import PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

BUCKETS_PER_SECOND = 10
SUBTYPE_PROBE_REQUEST = 0x04
MINIMUM_OBSERVED_SECONDS = 1.0
# Who uses the data airtime only matters when data fills some of the channel.
MINIMUM_DATA_UTILIZATION = 0.05
# Length on air, without the header the capture adapter added.
AIR_BYTES = "(len - COALESCE(radio_header_len, 0))"
THRESHOLDS = (
    "high_channel_utilization",
    "very_high_channel_utilization",
    "high_beacon_airtime",
    "high_retry_airtime",
    "slow_client_airtime",
    "slow_client_ratio",
    "min_frames_for_rates",
)


@dataclass
class _Talker:
    airtime_us: int = 0
    data_airtime_us: int = 0
    data_bytes: int = 0
    data_frames: int = 0
    frames: int = 0
    retry_airtime_us: int = 0
    rate_total: float = 0.0
    rated_frames: int = 0
    bssids: Counter[str] = field(default_factory=Counter)


@dataclass
class _Channel:
    frequency: int
    channel: int | None = None
    frames: int = 0
    unmeasured_frames: int = 0
    estimated_frames: int = 0
    estimated_us: int = 0
    airtime_us: int = 0
    categories: Counter[str] = field(default_factory=Counter)
    bssids: Counter[str] = field(default_factory=Counter)
    talkers: dict[str, _Talker] = field(default_factory=dict)

    @property
    def confidence(self) -> Confidence:
        """Findings that rest mostly on estimated airtime are less certain."""
        return "heuristic" if self.estimated_us * 2 > self.airtime_us else "high"


class AirtimeService:
    def __init__(
        self,
        repository: CaptureRepository,
        index: PacketIndexProvider,
        thresholds: Mapping[str, float],
    ) -> None:
        self._repository = repository
        self._index = index
        self._thresholds = {name: thresholds[name] for name in THRESHOLDS}

    def analyze(self, capture_id: str, limit: int = 10) -> dict[str, Any]:
        validate_limit(limit)
        capture = self._repository.get(capture_id)
        index = self._index.get(capture)
        with index.connect() as db:
            channels = _collect(db)
            observed, method = _observed_seconds(db, len(channels))
            reported = _reported_utilization(db)
            bssids = {
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT bssid FROM intact_packets WHERE subtype IN (?, ?)",
                    (SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE),
                )
            }
            results, findings = [], []
            for item in sorted(channels.values(), key=lambda entry: -entry.airtime_us):
                seconds = observed.get(item.frequency, 0.0)
                results.append(
                    self._describe(item, seconds, reported.get(item.frequency), bssids, limit)
                )
                findings.extend(self._findings(db, item, seconds, bssids))
        return {
            "capture_id": capture.capture_id,
            "airtime_available": any(item.airtime_us for item in channels.values()),
            "observed_time_method": method,
            "channels": results,
            "findings": sort_findings(findings),
            "thresholds_used": dict(self._thresholds),
        }

    def _describe(
        self,
        item: _Channel,
        seconds: float,
        reported: float | None,
        bssids: set[str],
        limit: int,
    ) -> dict[str, Any]:
        ordered = sorted(item.talkers.items(), key=lambda pair: (-pair[1].airtime_us, pair[0]))
        return {
            "channel": item.channel,
            "frequency_mhz": item.frequency,
            "band": band_for(item.frequency),
            "observed_seconds": round(seconds, 2),
            "frames": item.frames,
            "frames_with_estimated_airtime": item.estimated_frames,
            "frames_without_airtime": item.unmeasured_frames,
            "utilization_percent": _percent(item.airtime_us, seconds * 1e6),
            "ap_reported_utilization_percent": reported,
            "airtime_ms": round(item.airtime_us / 1000, 1),
            "airtime_share_percent": {
                name: _percent(value, item.airtime_us)
                for name, value in item.categories.most_common()
            },
            "by_bssid": [
                {
                    "bssid": bssid,
                    "airtime_ms": round(value / 1000, 1),
                    "share_percent": _percent(value, item.airtime_us),
                }
                for bssid, value in item.bssids.most_common(limit)
            ],
            "top_transmitters": [
                {
                    "mac": mac,
                    "role": "ap" if mac in bssids else "client",
                    "bssid": talker.bssids.most_common(1)[0][0] if talker.bssids else None,
                    "airtime_ms": round(talker.airtime_us / 1000, 1),
                    "share_percent": _percent(talker.airtime_us, item.airtime_us),
                    "frames": talker.frames,
                    "data_bytes": talker.data_bytes,
                    "average_data_rate_mbps": round(talker.rate_total / talker.rated_frames, 1)
                    if talker.rated_frames
                    else None,
                    "retry_share_percent": _percent(talker.retry_airtime_us, talker.airtime_us),
                }
                for mac, talker in ordered[:limit]
            ],
            "transmitter_count": len(ordered),
            "truncated": len(ordered) > limit or len(item.bssids) > limit,
        }

    def _findings(
        self, db: sqlite3.Connection, item: _Channel, seconds: float, bssids: set[str]
    ) -> list[Finding]:
        limits = self._thresholds
        if seconds < MINIMUM_OBSERVED_SECONDS or not item.airtime_us:
            return []
        name = f"channel {item.channel}" if item.channel else f"{item.frequency} MHz"
        on_channel = f"wlan_radio.frequency == {item.frequency}"
        findings: list[Finding] = []

        utilization = item.airtime_us / (seconds * 1e6)
        if utilization > limits["high_channel_utilization"]:
            critical = utilization > limits["very_high_channel_utilization"]
            findings.append(
                Finding(
                    id="AIR-HIGH-UTILIZATION",
                    severity="critical" if critical else "warning",
                    category="airtime",
                    subject=name,
                    title=(
                        f"Captured frames fill {utilization:.0%} of {name} (threshold "
                        f"{limits['high_channel_utilization']:.0%}); real use is higher, because "
                        "gaps between frames and undecoded traffic are not counted"
                    ),
                    confidence=item.confidence,
                    metrics={"utilization": round(utilization, 4)},
                    evidence=_select(db, on_channel, "frequency = ?", (item.frequency,)),
                )
            )

        beacons = (item.categories["beacons"] + item.categories["probe_responses"]) / (
            seconds * 1e6
        )
        if beacons > limits["high_beacon_airtime"]:
            senders = db.execute(
                "SELECT COUNT(DISTINCT bssid), MIN(data_rate) FROM intact_packets "
                "WHERE frequency = ? AND subtype = ?",
                (item.frequency, SUBTYPE_BEACON),
            ).fetchone()
            findings.append(
                Finding(
                    id="AIR-BEACON-OVERHEAD",
                    severity="warning",
                    category="airtime",
                    subject=name,
                    title=(
                        f"Beacons and probe responses from {senders[0]} network(s) use "
                        f"{beacons:.0%} of {name} before any data is sent (threshold "
                        f"{limits['high_beacon_airtime']:.0%}); fewer SSIDs or a higher minimum "
                        "rate would free it"
                    ),
                    confidence=item.confidence,
                    metrics={
                        "beacon_airtime": round(beacons, 4),
                        "networks": senders[0],
                        "lowest_beacon_rate_mbps": senders[1],
                    },
                    evidence=_select(
                        db,
                        f"{on_channel} && (wlan.fc.type_subtype == 0x0008 || "
                        "wlan.fc.type_subtype == 0x0005)",
                        "frequency = ? AND subtype IN (?, ?)",
                        (item.frequency, SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE),
                    ),
                )
            )

        data_airtime = item.categories["data"] + item.categories["data_retries"]
        retries = item.categories["data_retries"] / data_airtime if data_airtime else 0.0
        data_frames = sum(talker.data_frames for talker in item.talkers.values())
        if data_airtime < MINIMUM_DATA_UTILIZATION * seconds * 1e6:
            return findings
        if (
            data_frames >= limits["min_frames_for_rates"]
            and lowest_likely_rate(retries, data_frames) > limits["high_retry_airtime"]
        ):
            findings.append(
                Finding(
                    id="AIR-RETRY-OVERHEAD",
                    severity="warning",
                    category="airtime",
                    subject=name,
                    title=(
                        f"{retries:.0%} of the data airtime on {name} is spent on retransmissions "
                        f"(threshold {limits['high_retry_airtime']:.0%})"
                    ),
                    confidence=item.confidence,
                    metrics={"retry_airtime": round(retries, 4)},
                    evidence=_select(
                        db,
                        f"{on_channel} && wlan.fc.type == 2 && wlan.fc.retry == 1",
                        "frequency = ? AND subtype BETWEEN 32 AND 47 AND retry = 1",
                        (item.frequency,),
                    ),
                )
            )

        total_bytes = sum(talker.data_bytes for talker in item.talkers.values())
        for mac, talker in item.talkers.items():
            if (
                mac in bssids
                or talker.data_frames < limits["min_frames_for_rates"]
                or not total_bytes
                or not talker.data_bytes
                or not talker.data_airtime_us
            ):
                continue
            other_airtime = data_airtime - talker.data_airtime_us
            other_bytes = total_bytes - talker.data_bytes
            if not other_airtime or not other_bytes:
                continue  # nobody to compare with, or to slow down
            airtime_share = talker.data_airtime_us / data_airtime
            byte_share = talker.data_bytes / total_bytes
            # Bytes moved per microsecond by everyone else, against this client.
            times_slower = (other_bytes / other_airtime) / (
                talker.data_bytes / talker.data_airtime_us
            )
            if (
                airtime_share > limits["slow_client_airtime"]
                and times_slower > limits["slow_client_ratio"]
            ):
                rate = talker.rate_total / talker.rated_frames if talker.rated_frames else None
                findings.append(
                    Finding(
                        id="AIR-SLOW-CLIENT",
                        severity="warning",
                        category="airtime",
                        subject=mac,
                        title=(
                            f"Client {mac} uses {airtime_share:.0%} of the data airtime on {name} "
                            f"to send {byte_share:.0%} of the data"
                            + (f", at {rate:.1f} Mbps on average" if rate else "")
                            + "; it slows every other client on the channel"
                        ),
                        confidence=item.confidence,
                        metrics={
                            "airtime_share": round(airtime_share, 4),
                            "byte_share": round(byte_share, 4),
                            "times_slower_than_others": round(times_slower, 1),
                            "average_data_rate_mbps": round(rate, 1) if rate else None,
                        },
                        evidence=_select(
                            db,
                            f"{on_channel} && wlan.ta == {mac} && wlan.fc.type == 2",
                            "frequency = ? AND ta = ? AND subtype BETWEEN 32 AND 47",
                            (item.frequency, mac),
                        ),
                    )
                )
        return findings


def _collect(db: sqlite3.Connection) -> dict[int, _Channel]:
    channels: dict[int, _Channel] = {}
    rows = db.execute(
        "SELECT frequency, channel, ta, bssid, subtype, COALESCE(retry, 0) AS retry, "
        "COUNT(*) AS frames, COUNT(duration_us) AS measured, "
        "COALESCE(SUM(duration_us), 0) AS airtime, "
        "COALESCE(SUM(duration_us IS NULL AND data_rate > 0), 0) AS estimated, "
        # Bits divided by megabits per second gives microseconds.
        f"COALESCE(SUM(CASE WHEN duration_us IS NULL AND data_rate > 0 "
        f"THEN {AIR_BYTES} * 8 / data_rate END), 0) AS estimate, "
        f"COALESCE(SUM({AIR_BYTES}), 0) AS bytes, "
        "COALESCE(SUM(data_rate), 0) AS rates, COUNT(data_rate) AS rated "
        "FROM packets WHERE frequency IS NOT NULL AND subtype IS NOT NULL "
        "GROUP BY frequency, channel, ta, bssid, subtype, COALESCE(retry, 0)"
    )
    for row in rows:
        item = channels.setdefault(row["frequency"], _Channel(row["frequency"]))
        item.channel = item.channel or row["channel"]
        item.frames += row["frames"]
        item.estimated_frames += row["estimated"]
        item.unmeasured_frames += row["frames"] - row["measured"] - row["estimated"]
        estimate = round(row["estimate"])
        airtime = row["airtime"] + estimate
        item.estimated_us += estimate
        item.airtime_us += airtime
        category = _category(row["subtype"], row["retry"])
        item.categories[category] += airtime
        if is_unicast(row["bssid"]):
            item.bssids[row["bssid"]] += airtime
        if not is_unicast(row["ta"]):
            continue  # acknowledgements carry no transmitter address
        talker = item.talkers.setdefault(row["ta"], _Talker())
        talker.airtime_us += airtime
        talker.frames += row["frames"]
        if is_unicast(row["bssid"]):
            talker.bssids[row["bssid"]] += row["frames"]
        if category in ("data", "data_retries"):
            talker.data_airtime_us += airtime
            talker.data_bytes += row["bytes"]
            talker.data_frames += row["frames"]
            talker.rate_total += row["rates"]
            talker.rated_frames += row["rated"]
        if row["retry"]:
            talker.retry_airtime_us += airtime
    return channels


def _category(subtype: int, retry: int) -> str:
    if subtype == SUBTYPE_BEACON:
        return "beacons"
    if subtype == SUBTYPE_PROBE_RESPONSE:
        return "probe_responses"
    if subtype == SUBTYPE_PROBE_REQUEST:
        return "probe_requests"
    if subtype < 0x10:
        return "other_management"
    if subtype < 0x20:
        return "control"
    return "data_retries" if retry else "data"


def _observed_seconds(
    db: sqlite3.Connection, channel_count: int
) -> tuple[dict[int, float], str | None]:
    """How long the capture listened to each channel.

    With one channel that is the whole capture. A capture of several channels
    was probably hopping between them, so only the tenths of a second in which a
    channel was heard count for it.
    """
    if channel_count == 1:
        frequency, first, last = db.execute(
            "SELECT MAX(frequency), MIN(time_epoch), MAX(time_epoch) FROM packets"
        ).fetchone()
        return {frequency: last - first}, "capture_duration"
    rows = db.execute(
        "SELECT frequency, COUNT(DISTINCT CAST(time_epoch * ? AS INTEGER)) FROM packets "
        "WHERE frequency IS NOT NULL GROUP BY frequency",
        (BUCKETS_PER_SECOND,),
    )
    observed = {frequency: count / BUCKETS_PER_SECOND for frequency, count in rows}
    return observed, "active_tenths_of_a_second" if observed else None


def _reported_utilization(db: sqlite3.Connection) -> dict[int, float]:
    """The highest average utilization any AP on the channel advertises, in percent."""
    highest: dict[int, float] = {}
    for frequency, average in db.execute(
        "SELECT frequency, AVG(bss_channel_utilization) FROM packets WHERE frequency IS NOT NULL "
        "AND bss_channel_utilization IS NOT NULL GROUP BY frequency, bssid"
    ):
        percent = round(average / 255 * 100, 1)
        highest[frequency] = max(percent, highest.get(frequency, 0.0))
    return highest


def _select(
    db: sqlite3.Connection, display_filter: str, where: str, params: tuple[Any, ...]
) -> Evidence:
    rows = db.execute(
        f"SELECT number FROM packets WHERE {where} ORDER BY number", params
    ).fetchall()
    return evidence_from(display_filter, rows)


def _percent(part: float, whole: float) -> float | None:
    return round(part / whole * 100, 1) if whole else None
