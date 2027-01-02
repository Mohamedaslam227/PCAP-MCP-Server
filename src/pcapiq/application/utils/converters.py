"""Small conversion helpers used by analysis services."""

from datetime import UTC, datetime
import re
from typing import Any


def as_int(value: Any) -> int | None:
    try:
        text = str(value).strip()
        return int(text, 0) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None


def as_float(value: Any) -> float | None:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def epoch_to_iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()
    except (OverflowError, ValueError, OSError):  # a damaged time, such as the year 200,000
        return None


def timestamp_value(value: Any) -> float | None:
    """Parse an epoch number or an ISO-8601 time (TShark JSON uses the latter)."""
    number = as_float(value)
    if number is not None:
        return number
    if isinstance(value, str) and value:
        # TShark JSON gives nanoseconds; fromisoformat accepts at most microseconds.
        match = _ISO_FRACTION.match(value.strip().replace("Z", "+00:00"))
        if match is None:
            return None
        head, fraction, zone = match.groups()
        zone = zone or ""
        text = f"{head}.{fraction[:6]}{zone}" if fraction else f"{head}{zone}"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    return None


_ISO_FRACTION = re.compile(r"^([^.]+?)(?:\.(\d+))?([+-]\d{2}:?\d{2})?$")
