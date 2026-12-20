"""Packet filtering, dissection, lookup, and correlation use cases."""

from ipaddress import IPv4Address, ip_address
import math
from typing import Any

from pcapiq.application.utils.converters import as_int, timestamp_value
from pcapiq.config import FLOW_FIELDS, MAC_PATTERN
from pcapiq.schemas.errors import ValidationError
from pcapiq.schemas.models import CaptureInfo
from pcapiq.schemas.ports import PacketAnalyzer
from pcapiq.schemas.repositories import CaptureRepository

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


class PacketService:
    def __init__(self, repository: CaptureRepository, tshark: PacketAnalyzer) -> None:
        self._repository = repository
        self._tshark = tshark

    def filter(self, capture_id: str, filter_expression: str, limit: int = 100) -> dict[str, Any]:
        self._validate_limit(limit)
        normalized_filter = filter_expression.strip()
        if not normalized_filter:
            raise ValidationError("filter_expression must not be empty")

        capture = self._repository.get(capture_id)
        packets, truncated = self._summaries(capture, normalized_filter, limit)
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
        if packet_number < 1:
            raise ValidationError("packet_number must be greater than zero")
        capture = self._repository.get(capture_id)
        decoded = self._tshark.packet_json(capture, packet_number)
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

        expression = f"frame.time_epoch >= {start_time:.9f} && frame.time_epoch <= {end_time:.9f}"
        result = self.filter(capture_id, expression, limit)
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

        expression = f"frame.number >= {start_frame} && frame.number <= {end_frame}"
        result = self.filter(capture_id, expression, limit)
        result.update({"start_frame": start_frame, "end_frame": end_frame})
        return result

    def related(
        self,
        capture_id: str,
        packet_number: int,
        window_seconds: float = 10.0,
        limit: int = 500,
    ) -> dict[str, Any]:
        if packet_number < 1:
            raise ValidationError("packet_number must be greater than zero")
        self._validate_finite_number("window_seconds", window_seconds)
        if window_seconds <= 0 or window_seconds > 3600:
            raise ValidationError("window_seconds must be greater than 0 and at most 3600")
        self._validate_limit(limit)

        capture = self._repository.get(capture_id)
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
        correlation_filter, method, confidence = self._correlation_filter(source)

        clauses = [f"frame.number == {packet_number}"]
        if correlation_filter:
            clauses.append(f"({correlation_filter})")
        expression = f"({' || '.join(clauses)})"
        if timestamp is not None:
            expression += (
                f" && frame.time_epoch >= {timestamp - window_seconds:.9f}"
                f" && frame.time_epoch <= {timestamp + window_seconds:.9f}"
            )

        result = self.filter(capture_id, expression, limit)
        result.update(
            {
                "packet_number": packet_number,
                "found": True,
                "window_seconds": window_seconds,
                "correlation": {
                    "method": method,
                    "confidence": confidence,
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
        summaries, truncated = self._summaries(capture, normalized_filter or None, limit)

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
        if flow_id < 0:
            raise ValidationError("flow_id must be zero or greater")

        field_name, protocol_filter = specification
        expression = f"{field_name} == {flow_id}"
        if protocol_filter:
            expression = f"{protocol_filter} && {expression}"
        result = self.filter(capture_id, expression, limit)
        result.update({"flow_type": normalized_type, "flow_id": flow_id})
        return result

    def client_packets(self, capture_id: str, client_mac: str, limit: int = 1000) -> dict[str, Any]:
        normalized_mac = normalize_mac(client_mac, "client_mac")
        result = self.filter(capture_id, f"wlan.addr == {normalized_mac}", limit)
        result["client_mac"] = normalized_mac
        return result

    def ap_packets(self, capture_id: str, bssid: str, limit: int = 1000) -> dict[str, Any]:
        normalized_bssid = normalize_mac(bssid, "bssid")
        result = self.filter(capture_id, f"wlan.bssid == {normalized_bssid}", limit)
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

        if normalized_type == "dns":
            identifier = self._parse_identifier(normalized_key, "DNS", 0xFFFF)
            expression = f"dns.id == 0x{identifier:x}"
            normalized_key = f"0x{identifier:x}"
        elif normalized_type == "dhcp":
            identifier = self._parse_identifier(normalized_key, "DHCP", 0xFFFFFFFF)
            expression = f"dhcp.id == 0x{identifier:x}"
            normalized_key = f"0x{identifier:x}"
        elif normalized_type == "tcp":
            identifier = self._parse_identifier(normalized_key, "TCP stream", None)
            expression = f"tcp.stream == {identifier}"
            normalized_key = str(identifier)
        elif normalized_type == "eapol":
            normalized_key = normalize_mac(normalized_key, "transaction_key")
            expression = f"eapol && wlan.addr == {normalized_key}"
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

        result = self.filter(capture_id, f"({expression})", limit)
        result.update(
            {
                "transaction_type": normalized_type,
                "transaction_key": normalized_key,
            }
        )
        return result

    def _summaries(
        self, capture: CaptureInfo, display_filter: str | None, limit: int
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read at most ``limit`` packet summaries; stop TShark as soon as one more exists."""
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

    def _correlation_filter(self, row: dict[str, str]) -> tuple[str | None, str, str]:
        def value(name: str) -> str | None:
            text = row.get(name, "").strip()
            return text or None

        tcp_stream = value("tcp.stream")
        if tcp_stream and tcp_stream.isdigit():
            return f"tcp.stream == {tcp_stream}", "tcp.stream", "exact"

        dhcp_id = value("dhcp.id")
        if dhcp_id and as_int(dhcp_id) is not None:
            return f"dhcp.id == {dhcp_id}", "dhcp.id", "exact"

        dns_id = value("dns.id")
        if dns_id and as_int(dns_id) is not None:
            return f"dns.id == {dns_id}", "dns.id", "exact"

        udp_stream = value("udp.stream")
        if udp_stream and udp_stream.isdigit():
            return f"udp.stream == {udp_stream}", "udp.stream", "exact"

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
            return (
                f"wlan.bssid == {bssid} && wlan.addr == {client}",
                "wlan.client_bssid",
                "heuristic",
            )

        for prefix in ("ip", "ipv6"):
            source = valid_ip(value(f"{prefix}.src"))
            destination = valid_ip(value(f"{prefix}.dst"))
            if source and destination:
                return (
                    f"{prefix}.addr == {source} && {prefix}.addr == {destination}",
                    f"{prefix}.endpoints",
                    "heuristic",
                )

        source_mac = valid_mac(value("eth.src"))
        destination_mac = valid_mac(value("eth.dst"))
        if source_mac and destination_mac:
            return (
                f"eth.addr == {source_mac} && eth.addr == {destination_mac}",
                "ethernet.endpoints",
                "heuristic",
            )
        return None, "source_frame_only", "none"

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
