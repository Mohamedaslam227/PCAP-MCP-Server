"""Capture-wide analysis use cases."""

from typing import Any

from pcapiq.application.utils.converters import as_int, epoch_to_iso
from pcapiq.schemas.errors import ValidationError
from pcapiq.schemas.ports import PacketAnalyzer, PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

# Each check is a display filter the caller can paste into Wireshark. All of them
# are evaluated in one TShark pass; ``_failed_checks`` tells which ones matched.
VALIDATION_CHECKS = {
    "malformed_packets": "_ws.malformed",
    "truncated_packets": "frame.cap_len < frame.len",
    "missing_packet_info": "!frame.number || !frame.time_epoch || !frame.len || !frame.cap_len",
    "decode_failures": "_ws.expert.severity == 8388608",
    "unsupported_protocols": '_ws.expert.message contains "not implemented"',
}

VALIDATION_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",
    "_ws.malformed",
    "_ws.expert.severity",
    "_ws.expert.message",  # free text, so last
]
EXPERT_ERROR = "8388608"


def _failed_checks(row: dict[str, str]) -> list[str]:
    """Names of the validation checks a matching packet failed."""
    length, captured = as_int(row["frame.len"]), as_int(row["frame.cap_len"])
    failed = {
        "malformed_packets": bool(row["_ws.malformed"]),
        "truncated_packets": length is not None and captured is not None and captured < length,
        "missing_packet_info": not all(row[name] for name in VALIDATION_FIELDS[:4]),
        "decode_failures": EXPERT_ERROR in row["_ws.expert.severity"].split(","),
        "unsupported_protocols": "not implemented" in row["_ws.expert.message"],
    }
    return [name for name, matched in failed.items() if matched]


def metadata_number(
    metadata: dict[str, Any],
    key: str,
    converter: type[int] | type[float],
) -> int | float | None:
    raw_value = metadata.get(key)
    if raw_value is None:
        return None
    try:
        return converter(str(raw_value).split()[0])
    except (ValueError, TypeError):
        return None


def base_time_values(
    metadata: dict[str, Any],
) -> tuple[float | None, float | None, float | None]:
    return (
        metadata_number(metadata, "earliest_packet_time", float),
        metadata_number(metadata, "latest_packet_time", float),
        metadata_number(metadata, "capture_duration", float),
    )


class AnalysisService:
    def __init__(
        self,
        repository: CaptureRepository,
        tshark: PacketAnalyzer,
        index: PacketIndexProvider,
    ) -> None:
        self._repository = repository
        self._tshark = tshark
        self._index = index

    def overview(self, capture_id: str) -> dict[str, Any]:
        capture = self._repository.get(capture_id)
        info = self._tshark.capinfos(capture)
        with self._index.get(capture).connect() as db:
            count, first, last, total, smallest, largest = db.execute(
                "SELECT COUNT(*), MIN(time_epoch), MAX(time_epoch), "
                "COALESCE(SUM(len), 0), MIN(len), MAX(len) FROM packets"
            ).fetchone()
            protocols: set[str] = set()
            for (stack,) in db.execute(
                "SELECT DISTINCT protocols FROM packets WHERE protocols IS NOT NULL"
            ):
                protocols.update(part for part in stack.split(":") if part)
        duration = (last - first) if first is not None and last is not None else None
        return {
            "capture_id": capture.capture_id,
            "file_name": capture.file_path.name,
            "file_size_bytes": capture.file_size,
            "packet_count": count,
            "total_bytes": total,
            "start_time_epoch": first,
            "start_time": epoch_to_iso(first),
            "end_time_epoch": last,
            "end_time": epoch_to_iso(last),
            "duration_seconds": duration,
            "packets_per_second": metadata_number(info, "average_packet_rate", float),
            "bytes_per_second": metadata_number(info, "data_byte_rate", float),
            "bits_per_second": metadata_number(info, "data_bit_rate", float),
            "packet_size": {
                "minimum": smallest,
                "average": round(total / count, 1) if count else None,
                "maximum": largest,
            },
            "protocols": sorted(protocols),
            "file_problem": info["file_problem"],
        }

    def metadata(self, capture_id: str) -> dict[str, Any]:
        capture = self._repository.get(capture_id)
        info = self._tshark.capinfos(capture)
        start, end, duration = base_time_values(info)
        interfaces = [
            {
                "id": item.get("id"),
                "name": item.get("name"),
                "description": item.get("description"),
                "link_type": item.get("encapsulation"),
                "snaplen": as_int(item.get("capture_length")),
                "timestamp_precision": item.get("time_precision"),
                "operating_system": item.get("operating_system"),
                "packet_count": as_int(item.get("number_of_packets")),
            }
            for item in info.get("interfaces", [])
        ]
        return {
            "capture_id": capture.capture_id,
            "file_path": str(capture.file_path),
            "file_name": capture.file_path.name,
            "file_format": info.get("file_type"),
            "file_size": metadata_number(info, "file_size", int),
            "encapsulation": info.get("file_encapsulation"),
            "link_layer_type": info.get("file_encapsulation"),
            "snaplen": info.get("packet_size_limit"),
            "timestamp_precision": info.get("file_timestamp_precision"),
            "packet_count": metadata_number(info, "number_of_packets", int),
            "capture_comments": info.get("capture_comment"),
            "capture_hardware": info.get("capture_hardware"),
            "capture_operating_system": info.get("capture_oper_sys"),
            "capture_application": info.get("capture_application"),
            "start_time_epoch": start,
            "start_time": epoch_to_iso(start),
            "end_time_epoch": end,
            "end_time": epoch_to_iso(end),
            "duration_seconds": duration,
            "interface_count": metadata_number(info, "number_of_interfaces_in_file", int),
            "interfaces": interfaces,
            "file_problem": info["file_problem"],
        }

    def time_range(self, capture_id: str, bucket_count: int = 20) -> dict[str, Any]:
        if bucket_count < 1 or bucket_count > 100:
            raise ValidationError("bucket_count must be between 1 and 100")
        capture = self._repository.get(capture_id)
        info = self._tshark.capinfos(capture)
        start, end, duration = base_time_values(info)
        if start is None or end is None:  # Capinfos says nothing about a damaged file
            with self._index.get(capture).connect() as db:
                start, end = db.execute(
                    "SELECT MIN(time_epoch), MAX(time_epoch) FROM packets"
                ).fetchone()
            if not end:  # no packet has a time
                start = end = None
            duration = end - start if start is not None else None
        distribution: list[dict[str, Any]] = []

        if start is not None and end is not None:
            effective_duration = max(end - start, 0.0)
            width = effective_duration / bucket_count if effective_duration > 0 else 1.0
            packet_counts = [0] * bucket_count
            byte_counts = [0] * bucket_count
            with self._index.get(capture).connect() as db:
                rows = db.execute(
                    "SELECT CAST((time_epoch - ?) / ? AS INTEGER) AS bucket, "
                    "COUNT(*), COALESCE(SUM(len), 0) FROM packets "
                    "WHERE time_epoch IS NOT NULL GROUP BY bucket",
                    (start, width),
                ).fetchall()
            for bucket, packets, total_bytes in rows:
                index = 0 if effective_duration == 0 else max(0, min(bucket, bucket_count - 1))
                packet_counts[index] += packets
                byte_counts[index] += total_bytes

            for index in range(bucket_count):
                bucket_start = start + index * width
                bucket_end = end if index == bucket_count - 1 else bucket_start + width
                distribution.append(
                    {
                        "bucket": index,
                        "start_time_epoch": bucket_start,
                        "start_time": epoch_to_iso(bucket_start),
                        "end_time_epoch": bucket_end,
                        "end_time": epoch_to_iso(bucket_end),
                        "packet_count": packet_counts[index],
                        "byte_count": byte_counts[index],
                    }
                )

        return {
            "capture_id": capture.capture_id,
            "first_packet_epoch": start,
            "first_packet": epoch_to_iso(start),
            "last_packet_epoch": end,
            "last_packet": epoch_to_iso(end),
            "duration_seconds": duration,
            "strict_time_order": info.get("strict_time_order"),
            "bucket_count": bucket_count,
            "distribution": distribution,
            "file_problem": info["file_problem"],
        }

    def validate(self, capture_id: str, example_limit: int = 20) -> dict[str, Any]:
        if example_limit < 0 or example_limit > 100:
            raise ValidationError("example_limit must be between 0 and 100")
        capture = self._repository.get(capture_id)
        info = self._tshark.capinfos(capture)

        issues: dict[str, Any] = {
            name: {"count": 0, "example_frames": [], "display_filter": display_filter}
            for name, display_filter in VALIDATION_CHECKS.items()
        }
        any_check = " || ".join(f"({check})" for check in VALIDATION_CHECKS.values())
        for row in self._tshark.iter_fields(
            capture, VALIDATION_FIELDS, any_check, all_occurrences=True
        ):
            number = as_int(row["frame.number"])
            for name in _failed_checks(row):
                issue = issues[name]
                issue["count"] += 1
                if number is not None and len(issue["example_frames"]) < example_limit:
                    issue["example_frames"].append(number)

        chronological = str(info.get("strict_time_order", "")).lower() == "true"
        issues["invalid_timestamps"] = {
            "count": issues["missing_packet_info"]["count"],
            "strict_time_order": chronological,
        }
        serious_count = sum(
            issues[name]["count"]
            for name in (
                "malformed_packets",
                "truncated_packets",
                "missing_packet_info",
                "decode_failures",
            )
        )
        return {
            "capture_id": capture.capture_id,
            "valid": serious_count == 0 and info["file_problem"] is None,
            "readable": True,
            "file_problem": info["file_problem"],
            "packet_count": metadata_number(info, "number_of_packets", int),
            "strict_time_order": chronological,
            "issues_are_overlapping": True,
            "issues": issues,
        }
