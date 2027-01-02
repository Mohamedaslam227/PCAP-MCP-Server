"""Capture-wide analysis MCP tools."""

from typing import Any

from pcapiq.bootstrap import container


def get_capture_overview(capture_id: str) -> dict[str, Any]:
    """Summarize a loaded capture: size, timing, rates, and protocols present.

    Use this first after ``load_capture``. It reports packet and byte totals,
    first/last timestamps and duration, average packet, byte, and bit rates,
    minimum/average/maximum packet size, and every protocol layer observed.
    The first analysis call on a capture builds a packet index (one TShark
    pass); later calls reuse it and return in milliseconds. ``file_problem``
    says when the file is cut short or damaged, and so read only in part.

    Args:
        capture_id: ID of a currently loaded capture.

    Returns:
        Totals, time range, rates, packet-size statistics, and sorted protocols.
    """
    return container().analysis.overview(capture_id)


def get_capture_metadata(capture_id: str) -> dict[str, Any]:
    """Inspect PCAP/PCAPNG container metadata and capture interfaces.

    Use this for file format, link-layer encapsulation (for example
    IEEE 802.11 plus radiotap header), snap length, timestamp precision,
    capture hardware/OS/application, capture comments, and per-interface
    details for multi-interface PCAPNG files. Data comes from Capinfos; no
    packets are dissected.

    Args:
        capture_id: ID of a currently loaded capture.

    Returns:
        File, timing, capture-host, and interface metadata when available.
    """
    return container().analysis.metadata(capture_id)


def get_capture_time_range(capture_id: str, bucket_count: int = 20) -> dict[str, Any]:
    """Divide the capture time range into packet and byte-count buckets.

    Use this to locate bursts, quiet intervals, or the part of a capture
    worth filtering in more detail. Every packet is assigned to one evenly
    sized time bucket; counts come from the packet index.

    Args:
        capture_id: ID of a currently loaded capture.
        bucket_count: Number of buckets to generate, from 1 through 100.

    Returns:
        Overall time range plus timestamped packet/byte totals per bucket.
    """
    return container().analysis.time_range(capture_id, bucket_count)


def validate_capture(capture_id: str, example_limit: int = 20) -> dict[str, Any]:
    """Check capture readability and common packet-quality problems.

    Checks malformed packets, captured-length truncation, missing core frame
    fields, severe decode errors, unsupported protocols, and strict
    chronological order. Each issue includes the Wireshark display filter
    used, so it can be reproduced in Wireshark. Issue categories can overlap.
    ``file_problem`` says when the file is cut short or damaged.

    Args:
        capture_id: ID of a currently loaded capture.
        example_limit: Maximum example frame numbers per issue, 0 through 100.
            Counts always include all matches.

    Returns:
        Overall validity, packet count, time-order status, and issue counts
        with display filters and example frame numbers.
    """
    return container().analysis.validate(capture_id, example_limit)
