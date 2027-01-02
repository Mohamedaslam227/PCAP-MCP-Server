"""Packet filtering, dissection, lookup, and correlation use cases.

Lookups with a known shape (frame or time ranges, clients, APs, streams,
transactions) are answered from the capture index when it is ready and can
answer them exactly. Everything else, including any display filter the caller
writes, runs through TShark. Both paths return the same packets.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from ipaddress import IPv4Address, ip_address
import logging
import math
import sqlite3
from typing import Any

from pcapiq.application.utils.converters import as_int, timestamp_value
from pcapiq.config import FLOW_FIELDS, MAC_PATTERN
from pcapiq.schemas.errors import ValidationError
from pcapiq.schemas.models import CaptureInfo
from pcapiq.schemas.ports import PacketAnalyzer, PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

logger = logging.getLogger(__name__)

# A frame made only of these layers is a management, control, or encrypted data
# frame: nothing in it is reassembled from, or matched with, distant frames.
SELF_CONTAINED_LAYERS = frozenset({"radiotap", "wlan_radio", "wlan", "data"})

MAX_IDENTIFIER = 0x7FFFFFFF  # the largest packet count TShark accepts

WLAN_ADDRESS_COLUMNS = ("ta", "ra", "sa", "da", "bssid")
INVOLVES_MAC = f"? IN ({', '.join(WLAN_ADDRESS_COLUMNS)})"

CORRELATION_FIELDS = [
    "frame.time_epoch",
    "tcp.stream",
    "dhcp.id",
    "dns.id",
    "udp.stream",
    "wlan.bssid",
    "wlan.sa",
    "wlan.da",
    "wlan.ta",
    "wlan.ra",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "eth.src",
    "eth.dst",
]


# Index column behind each correlation field, and how TShark prints its value.
# Ethernet addresses are not indexed.
CORRELATION_COLUMNS = {
    "frame.time_epoch": ("time_epoch", "{!r}"),
    "tcp.stream": ("tcp_stream", "{}"),
    "dhcp.id": ("dhcp_id", "0x{:08x}"),
    "dns.id": ("dns_id", "0x{:04x}"),
    "udp.stream": ("udp_stream", "{}"),
    "wlan.bssid": ("bssid", "{}"),
    "wlan.sa": ("sa", "{}"),
    "wlan.da": ("da", "{}"),
    "wlan.ta": ("ta", "{}"),
    "wlan.ra": ("ra", "{}"),
    "ip.src": ("ip_src", "{}"),
    "ip.dst": ("ip_dst", "{}"),
    "ipv6.src": ("ipv6_src", "{}"),
    "ipv6.dst": ("ipv6_dst", "{}"),
}


@dataclass(frozen=True, slots=True)
class IndexQuery:
    """The SQL equivalent of a display filter, and the columns it matches on."""

    where: str
    params: tuple[Any, ...] = ()
    columns: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Correlation:
    method: str
    confidence: str
    display_filter: str | None = None
    query: IndexQuery | None = None


def _validate_packet_number(packet_number: int) -> None:
    if not 1 <= packet_number <= MAX_IDENTIFIER:
        raise ValidationError(f"packet_number must be between 1 and {MAX_IDENTIFIER}")


class PacketService:
    def __init__(
        self,
        repository: CaptureRepository,
        tshark: PacketAnalyzer,
        index: PacketIndexProvider | None = None,
    ) -> None:
        self._repository = repository
        self._tshark = tshark
        self._index = index

    def filter(self, capture_id: str, filter_expression: str, limit: int = 100) -> dict[str, Any]:
        return self._find(capture_id, filter_expression, limit)

    def _find(
        self,
        capture_id: str,
        filter_expression: str,
        limit: int,
        query: IndexQuery | None = None,
    ) -> dict[str, Any]:
        """Packets matching a display filter; ``query`` is its index equivalent, if it has one."""
        self._validate_limit(limit)
        normalized_filter = filter_expression.strip()
        if not normalized_filter:
            raise ValidationError("filter_expression must not be empty")

        capture = self._repository.get(capture_id)
        packets, truncated = self._summaries(capture, normalized_filter, limit, query)
        return {
            "capture_id": capture.capture_id,
            "filter_expression": normalized_filter,
            "packet_count": len(packets),
            "limit": limit,
            "truncated": truncated,
            "packets": packets,
        }

    def dissect(
        self,
        capture_id: str,
        packet_number: int,
        layers: list[str] | None = None,
    ) -> dict[str, Any]:
        _validate_packet_number(packet_number)
        capture = self._repository.get(capture_id)
        decoded = self._tshark.packet_json(
            capture, packet_number, self_contained=self._is_self_contained(capture, packet_number)
        )
        if decoded is None:
            return {
                "capture_id": capture.capture_id,
                "packet_number": packet_number,
                "found": False,
                "packet": None,
            }

        frame = decoded.get("frame", {})
        protocols = [part for part in str(frame.get("frame.protocols", "")).split(":") if part]
        wanted = {name.strip().lower() for name in layers or [] if name.strip()}
        selected = {
            name: fields for name, fields in decoded.items() if not wanted or name.lower() in wanted
        }
        return {
            "capture_id": capture.capture_id,
            "packet_number": packet_number,
            "found": True,
            "packet": {
                "frame_number": as_int(frame.get("frame.number")),
                "timestamp": timestamp_value(frame.get("frame.time_epoch")),
                "protocols": protocols,
                "layer_names": list(decoded),
                "layers": selected,
            },
        }

    def by_time_range(
        self,
        capture_id: str,
        start_time: float,
        end_time: float,
        limit: int = 1000,
    ) -> dict[str, Any]:
        self._validate_finite_number("start_time", start_time)
        self._validate_finite_number("end_time", end_time)
        if start_time > end_time:
            raise ValidationError("start_time must not be greater than end_time")

        expression = _time_range_filter(float(start_time), float(end_time))
        query = IndexQuery("time_epoch BETWEEN ? AND ?", (start_time, end_time), ("time_epoch",))
        result = self._find(capture_id, expression, limit, query)
        result.update({"start_time": start_time, "end_time": end_time})
        return result

    def between_frames(
        self,
        capture_id: str,
        start_frame: int,
        end_frame: int,
        limit: int = 1000,
    ) -> dict[str, Any]:
        if start_frame < 1:
            raise ValidationError("start_frame must be greater than zero")
        if end_frame < start_frame:
            raise ValidationError("end_frame must not be less than start_frame")
        start_frame, end_frame = min(start_frame, MAX_IDENTIFIER), min(end_frame, MAX_IDENTIFIER)

        expression = f"frame.number >= {start_frame} && frame.number <= {end_frame}"
        query = IndexQuery("number BETWEEN ? AND ?", (start_frame, end_frame))
        result = self._find(capture_id, expression, limit, query)
        result.update({"start_frame": start_frame, "end_frame": end_frame})
        return result

    def related(
        self,
        capture_id: str,
        packet_number: int,
        window_seconds: float = 10.0,
        limit: int = 500,
    ) -> dict[str, Any]:
        _validate_packet_number(packet_number)
        self._validate_finite_number("window_seconds", window_seconds)
        if window_seconds <= 0 or window_seconds > 3600:
            raise ValidationError("window_seconds must be greater than 0 and at most 3600")
        self._validate_limit(limit)

        capture = self._repository.get(capture_id)
        source = self._indexed_correlation_row(capture, packet_number)
        if source is None or (
            self._correlate(source).display_filter is None
            and not (source["wlan.ta"] or source["wlan.ra"])
        ):
            # No index, no such frame in it, or a wired frame that can only be
            # matched by its Ethernet addresses, which are not indexed.
            source = next(
                iter(
                    self._tshark.iter_fields(
                        capture,
                        CORRELATION_FIELDS,
                        f"frame.number == {packet_number}",
                        read_count=packet_number,
                    )
                ),
                None,
            )
        if source is None:
            return {
                "capture_id": capture.capture_id,
                "packet_number": packet_number,
                "found": False,
                "correlation": None,
                "packets": [],
            }
        timestamp = timestamp_value(source.get("frame.time_epoch"))
        correlation = self._correlate(source)

        clauses = [f"frame.number == {packet_number}"]
        if correlation.display_filter:
            clauses.append(f"({correlation.display_filter})")
        expression = f"({' || '.join(clauses)})"
        query = correlation.query
        if query is not None:
            query = IndexQuery(
                f"(number = ? OR ({query.where}))", (packet_number, *query.params), query.columns
            )
        if timestamp is not None:
            start, end = timestamp - window_seconds, timestamp + window_seconds
            expression += f" && {_time_range_filter(start, end)}"
            if query is not None:
                query = IndexQuery(
                    f"{query.where} AND time_epoch BETWEEN ? AND ?",
                    (*query.params, start, end),
                    (*query.columns, "time_epoch"),
                )

        result = self._find(capture_id, expression, limit, query)
        result.update(
            {
                "packet_number": packet_number,
                "found": True,
                "window_seconds": window_seconds,
                "correlation": {
                    "method": correlation.method,
                    "confidence": correlation.confidence,
                    "source_timestamp": timestamp,
                },
            }
        )
        return result

    def timeline(
        self,
        capture_id: str,
        filter_expression: str = "",
        limit: int = 1000,
    ) -> dict[str, Any]:
        self._validate_limit(limit)
        capture = self._repository.get(capture_id)
        normalized_filter = filter_expression.strip()
        summaries, truncated = self._summaries(
            capture,
            normalized_filter or None,
            limit,
            None if normalized_filter else IndexQuery("1"),
        )

        summaries.sort(
            key=lambda packet: (
                packet["timestamp"] is None,
                packet["timestamp"] or 0.0,
                packet["frame_number"] or 0,
            )
        )
        first_timestamp = next(
            (item["timestamp"] for item in summaries if item["timestamp"] is not None),
            None,
        )
        previous_timestamp: float | None = None
        events: list[dict[str, Any]] = []
        for summary in summaries:
            timestamp = summary["timestamp"]
            event = dict(summary)
            event["delta_seconds"] = (
                timestamp - previous_timestamp
                if timestamp is not None and previous_timestamp is not None
                else None
            )
            event["elapsed_seconds"] = (
                timestamp - first_timestamp
                if timestamp is not None and first_timestamp is not None
                else None
            )
            if timestamp is not None:
                previous_timestamp = timestamp
            events.append(event)

        return {
            "capture_id": capture.capture_id,
            "filter_expression": normalized_filter or None,
            "event_count": len(events),
            "limit": limit,
            "truncated": truncated,
            "events": events,
        }

    def flow(
        self,
        capture_id: str,
        flow_type: str,
        flow_id: int,
        limit: int = 1000,
    ) -> dict[str, Any]:
        normalized_type = flow_type.strip().lower()
        specification = FLOW_FIELDS.get(normalized_type)
        if specification is None:
            raise ValidationError("flow_type must be one of: tcp, udp, quic, tls, http")
        if not 0 <= flow_id <= MAX_IDENTIFIER:
            raise ValidationError(f"flow_id must be between 0 and {MAX_IDENTIFIER}")

        field_name, protocol_filter = specification
        expression = f"{field_name} == {flow_id}"
        if protocol_filter:
            expression = f"{protocol_filter} && {expression}"
        query = None
        if normalized_type in ("tcp", "udp"):
            column = f"{normalized_type}_stream"
            query = IndexQuery(f"{column} = ?", (flow_id,), (column,))
        result = self._find(capture_id, expression, limit, query)
        result.update({"flow_type": normalized_type, "flow_id": flow_id})
        return result

    def client_packets(self, capture_id: str, client_mac: str, limit: int = 1000) -> dict[str, Any]:
        normalized_mac = normalize_mac(client_mac, "client_mac")
        query = IndexQuery(INVOLVES_MAC, (normalized_mac,), WLAN_ADDRESS_COLUMNS)
        result = self._find(capture_id, f"wlan.addr == {normalized_mac}", limit, query)
        result["client_mac"] = normalized_mac
        return result

    def ap_packets(self, capture_id: str, bssid: str, limit: int = 1000) -> dict[str, Any]:
        normalized_bssid = normalize_mac(bssid, "bssid")
        query = IndexQuery("bssid = ?", (normalized_bssid,), ("bssid",))
        result = self._find(capture_id, f"wlan.bssid == {normalized_bssid}", limit, query)
        result["bssid"] = normalized_bssid
        return result

    def transaction(
        self,
        capture_id: str,
        transaction_type: str,
        transaction_key: str,
        limit: int = 1000,
    ) -> dict[str, Any]:
        normalized_type = transaction_type.strip().lower()
        normalized_key = transaction_key.strip()
        if not normalized_key:
            raise ValidationError("transaction_key must not be empty")

        query: IndexQuery | None = None
        if normalized_type == "dns":
            identifier = self._parse_identifier(normalized_key, "DNS", 0xFFFF)
            expression = f"dns.id == 0x{identifier:x}"
            query = IndexQuery("dns_id = ?", (identifier,), ("dns_id",))
            normalized_key = f"0x{identifier:x}"
        elif normalized_type == "dhcp":
            identifier = self._parse_identifier(normalized_key, "DHCP", 0xFFFFFFFF)
            expression = f"dhcp.id == 0x{identifier:x}"
            query = IndexQuery("dhcp_id = ?", (identifier,), ("dhcp_id",))
            normalized_key = f"0x{identifier:x}"
        elif normalized_type == "tcp":
            identifier = self._parse_identifier(normalized_key, "TCP stream", MAX_IDENTIFIER)
            expression = f"tcp.stream == {identifier}"
            query = IndexQuery("tcp_stream = ?", (identifier,), ("tcp_stream",))
            normalized_key = str(identifier)
        elif normalized_type == "eapol":
            normalized_key = normalize_mac(normalized_key, "transaction_key")
            expression = f"eapol && wlan.addr == {normalized_key}"
            query = IndexQuery(
                f"protocols || ':' LIKE '%:eapol:%' AND {INVOLVES_MAC}",
                (normalized_key,),
                ("protocols", *WLAN_ADDRESS_COLUMNS),
            )
        elif normalized_type == "arp":
            try:
                address = ip_address(normalized_key)
            except ValueError as error:
                raise ValidationError(
                    "transaction_key must be a valid IPv4 address for ARP"
                ) from error
            if not isinstance(address, IPv4Address):
                raise ValidationError("transaction_key must be an IPv4 address for ARP")
            normalized_key = str(address)
            expression = (
                f"arp.src.proto_ipv4 == {normalized_key} || arp.dst.proto_ipv4 == {normalized_key}"
            )
        else:
            raise ValidationError("transaction_type must be one of: dns, dhcp, tcp, eapol, arp")

        result = self._find(capture_id, f"({expression})", limit, query)
        result.update(
            {
                "transaction_type": normalized_type,
                "transaction_key": normalized_key,
            }
        )
        return result

    def _summaries(
        self,
        capture: CaptureInfo,
        display_filter: str | None,
        limit: int,
        query: IndexQuery | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read at most ``limit`` packet summaries; stop TShark as soon as one more exists."""
        if query is not None:
            indexed = self._indexed_summaries(capture, query, limit)
            if indexed is not None:
                return indexed
        info_field = self._tshark.info_column_field()
        fields = ["frame.number", "frame.time_epoch", "frame.protocols", info_field]
        packets: list[dict[str, Any]] = []
        truncated = False
        rows = self._tshark.iter_fields(capture, fields, display_filter)
        try:
            for row in rows:
                if len(packets) == limit:
                    truncated = True
                    break
                packets.append(
                    {
                        "frame_number": as_int(row["frame.number"]),
                        "timestamp": timestamp_value(row["frame.time_epoch"]),
                        "protocols": [part for part in row["frame.protocols"].split(":") if part],
                        "summary": row[info_field],
                    }
                )
        finally:
            close = getattr(rows, "close", None)
            if close is not None:
                close()
        return packets, truncated

    def _query_index(
        self, capture: CaptureInfo, sql: str, params: tuple[Any, ...], columns: tuple[str, ...]
    ) -> list[sqlite3.Row] | None:
        """Rows from the index, or None when TShark has to answer instead."""
        index = self._index.peek(capture) if self._index is not None else None
        if index is None or not index.answers_exactly(columns):
            return None
        try:
            with index.connect() as db:
                return db.execute(sql, params).fetchall()
        except sqlite3.Error:  # for example, deleted by another process a moment ago
            logger.warning("Index lookup failed; using TShark", exc_info=True)
            return None

    def _is_self_contained(self, capture: CaptureInfo, packet_number: int) -> bool:
        rows = self._query_index(
            capture,
            "SELECT protocols, retry FROM packets WHERE number = ?",
            (packet_number,),
            ("protocols", "retry"),
        )
        # Wireshark links a retry to the original frame by number, so retries
        # need the real numbering.
        return (
            bool(rows)
            and not rows[0]["retry"]
            and SELF_CONTAINED_LAYERS.issuperset((rows[0]["protocols"] or "unknown").split(":"))
        )

    def _indexed_summaries(
        self, capture: CaptureInfo, query: IndexQuery, limit: int
    ) -> tuple[list[dict[str, Any]], bool] | None:
        rows = self._query_index(
            capture,
            "SELECT number, time_epoch, protocols, info FROM packets "
            f"WHERE {query.where} ORDER BY number LIMIT ?",
            (*query.params, limit + 1),
            ("info", *query.columns),
        )
        if rows is None:
            return None
        packets = [
            {
                "frame_number": row["number"],
                "timestamp": row["time_epoch"],
                "protocols": [part for part in (row["protocols"] or "").split(":") if part],
                "summary": row["info"] or "",
            }
            for row in rows[:limit]
        ]
        return packets, len(rows) > limit

    def _indexed_correlation_row(
        self, capture: CaptureInfo, packet_number: int
    ) -> dict[str, str] | None:
        """The source frame's correlation fields, printed the way TShark prints them."""
        names = ", ".join(column for column, _ in CORRELATION_COLUMNS.values())
        rows = self._query_index(
            capture, f"SELECT {names} FROM packets WHERE number = ?", (packet_number,), ()
        )
        if not rows:
            return None
        return {
            name: "" if rows[0][column] is None else template.format(rows[0][column])
            for name, (column, template) in CORRELATION_COLUMNS.items()
        }

    def _correlate(self, row: dict[str, str]) -> Correlation:
        def value(name: str) -> str | None:
            text = row.get(name, "").strip()
            return text or None

        tcp_stream = value("tcp.stream")
        if tcp_stream and tcp_stream.isdigit():
            return _stream_correlation("tcp.stream", "tcp_stream", tcp_stream)

        dhcp_id = value("dhcp.id")
        if dhcp_id and as_int(dhcp_id) is not None:
            return _stream_correlation("dhcp.id", "dhcp_id", dhcp_id)

        dns_id = value("dns.id")
        if dns_id and as_int(dns_id) is not None:
            return _stream_correlation("dns.id", "dns_id", dns_id)

        udp_stream = value("udp.stream")
        if udp_stream and udp_stream.isdigit():
            return _stream_correlation("udp.stream", "udp_stream", udp_stream)

        bssid = valid_mac(value("wlan.bssid"))
        wlan_addresses = [valid_mac(value(f"wlan.{name}")) for name in ("sa", "da", "ta", "ra")]
        client = next(
            (
                address
                for address in wlan_addresses
                if address and address != bssid and not address.startswith("ff:ff")
            ),
            None,
        )
        if bssid and client:
            return Correlation(
                "wlan.client_bssid",
                "heuristic",
                f"wlan.bssid == {bssid} && wlan.addr == {client}",
                IndexQuery(f"bssid = ? AND {INVOLVES_MAC}", (bssid, client), WLAN_ADDRESS_COLUMNS),
            )

        for prefix in ("ip", "ipv6"):
            source = valid_ip(value(f"{prefix}.src"))
            destination = valid_ip(value(f"{prefix}.dst"))
            if source and destination:
                columns = (f"{prefix}_src", f"{prefix}_dst")
                either = f"? IN ({', '.join(columns)})"
                return Correlation(
                    f"{prefix}.endpoints",
                    "heuristic",
                    f"{prefix}.addr == {source} && {prefix}.addr == {destination}",
                    IndexQuery(f"{either} AND {either}", (source, destination), columns),
                )

        source_mac = valid_mac(value("eth.src"))
        destination_mac = valid_mac(value("eth.dst"))
        if source_mac and destination_mac:
            return Correlation(
                "ethernet.endpoints",
                "heuristic",
                f"eth.addr == {source_mac} && eth.addr == {destination_mac}",
            )
        return Correlation("source_frame_only", "none", query=IndexQuery("0"))

    @staticmethod
    def _parse_identifier(value: str, label: str, maximum: int | None) -> int:
        try:
            identifier = int(value, 0)
        except ValueError as error:
            raise ValidationError(f"{label} identifier must be an integer") from error
        if identifier < 0 or (maximum is not None and identifier > maximum):
            suffix = f" through {maximum}" if maximum is not None else " or greater"
            raise ValidationError(f"{label} identifier must be 0{suffix}")
        return identifier

    @staticmethod
    def _validate_limit(limit: int) -> None:
        if limit < 1 or limit > 1000:
            raise ValidationError("limit must be between 1 and 1000")

    @staticmethod
    def _validate_finite_number(name: str, value: float) -> None:
        if not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValidationError(f"{name} must be a finite number")


def _time_range_filter(start: float, end: float) -> str:
    """An inclusive display filter for timestamps taken from tool results.

    Results carry timestamps as floats, which are about 0.1 microseconds off for
    nanosecond captures. Widening each bound by half a float step keeps the
    frames those timestamps came from inside the range, as the index does.
    """
    first = Decimal(start) - Decimal(math.ulp(start)) / 2
    last = Decimal(end) + Decimal(math.ulp(end)) / 2
    return f"frame.time_epoch >= {first:.9f} && frame.time_epoch <= {last:.9f}"


def _stream_correlation(field: str, column: str, value: str) -> Correlation:
    return Correlation(
        field,
        "exact",
        f"{field} == {value}",
        IndexQuery(f"{column} = ?", (as_int(value),), (column,)),
    )


def normalize_mac(value: str, field_name: str) -> str:
    """Validate user MAC input (colon or hyphen separated) and return lowercase colon form."""
    normalized = value.strip().lower().replace("-", ":")
    if not MAC_PATTERN.fullmatch(normalized):
        raise ValidationError(f"{field_name} must be a MAC address such as aa:bb:cc:dd:ee:ff")
    return normalized


def valid_mac(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = value.lower().replace("-", ":")
    return normalized if MAC_PATTERN.fullmatch(normalized) else None


def valid_ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None
