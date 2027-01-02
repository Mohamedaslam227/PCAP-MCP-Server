"""Diagnostic thresholds: defaults plus an optional user TOML override.

Every analysis that raises a finding reports the thresholds it applied in
``thresholds_used``, so engineers can see why a verdict was reached and
override it with ``PCAPIQ_THRESHOLDS=/path/to/thresholds.toml``:

    [thresholds]
    low_signal_dbm = -67
    high_retry_rate = 0.15
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import tomllib
from types import MappingProxyType

from pcapiq.schemas.errors import ConfigurationError

DEFAULT_THRESHOLDS: Mapping[str, float] = MappingProxyType(
    {
        "low_signal_dbm": -70,
        "very_low_signal_dbm": -80,
        "high_retry_rate": 0.10,
        "very_high_retry_rate": 0.25,
        "min_frames_for_rates": 20,
        "slow_connection_ms": 2000,
        "high_channel_utilization": 0.50,
        "very_high_channel_utilization": 0.75,
        "high_beacon_airtime": 0.10,
        "high_retry_airtime": 0.20,
        "slow_client_airtime": 0.20,
        "slow_client_ratio": 3,
        "slow_roam_ms": 150,
        "ping_pong_seconds": 30,
        "deauth_flood_per_second": 10,
    }
)

THRESHOLD_DESCRIPTIONS: Mapping[str, str] = MappingProxyType(
    {
        "low_signal_dbm": "Average received signal (dBm) below which a device is flagged as weak.",
        "very_low_signal_dbm": "Average received signal (dBm) below which a weak signal is critical.",
        "high_retry_rate": "Fraction of data frames with the retry bit set that is flagged once enough frames prove it.",
        "very_high_retry_rate": "Retry fraction above which a proven retry finding is critical.",
        "min_frames_for_rates": "Minimum frames before signal or retry rates are judged.",
        "slow_connection_ms": "Time to join a network (authentication through DHCP) that is flagged.",
        "high_channel_utilization": "Fraction of a channel's time filled by captured frames that is flagged.",
        "very_high_channel_utilization": "Channel utilization above which the finding is critical.",
        "high_beacon_airtime": "Fraction of a channel's time used by beacons and probe responses that is flagged.",
        "high_retry_airtime": "Fraction of a channel's data airtime spent on retransmissions that is flagged.",
        "slow_client_airtime": "Share of a channel's data airtime a client must exceed to be called slow.",
        "slow_client_ratio": "How many times less data per airtime a slow client moves than the channel's other devices.",
        "slow_roam_ms": "Time to move to another AP (authentication through key handshake) that is flagged.",
        "ping_pong_seconds": "Returning to the previous AP within this many seconds counts as ping-pong.",
        "deauth_flood_per_second": "Deauthentication frames within one second, for one AP, above which a flood is flagged.",
    }
)


def load_thresholds(path: str | None) -> dict[str, float]:
    """Return defaults merged with the TOML file at ``path`` (if given)."""
    thresholds = dict(DEFAULT_THRESHOLDS)
    if not path:
        return thresholds

    file_path = Path(path).expanduser()
    try:
        with file_path.open("rb") as handle:
            document = tomllib.load(handle)
    except FileNotFoundError as error:
        raise ConfigurationError(f"Thresholds file not found: {file_path}") from error
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigurationError(f"Thresholds file could not be read: {error}") from error

    overrides = document.get("thresholds", document)
    if not isinstance(overrides, dict):
        raise ConfigurationError("[thresholds] must be a table of numbers")

    unknown = sorted(set(overrides) - set(DEFAULT_THRESHOLDS))
    if unknown:
        raise ConfigurationError(
            f"Unknown threshold(s): {', '.join(unknown)}",
            details={"supported": sorted(DEFAULT_THRESHOLDS)},
        )
    for name, value in overrides.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigurationError(f"Threshold {name} must be a number")
        thresholds[name] = value
    return thresholds
