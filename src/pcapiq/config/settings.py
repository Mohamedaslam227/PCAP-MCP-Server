"""Runtime settings read once from environment variables."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import os
from pathlib import Path
import sys

from pcapiq.schemas.errors import ConfigurationError

DEFAULT_TSHARK_TIMEOUT_SECONDS = 300.0
DEFAULT_CACHE_MAX_MB = 2048
DEFAULT_CACHE_TTL_HOURS = 24.0


def default_cache_dir() -> Path:
    """Return the per-user cache directory for capture indexes."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "pcapiq" / "cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "pcapiq"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "pcapiq"


def _positive_number(environ: Mapping[str, str], name: str, default: float) -> float:
    raw = environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as error:
        raise ConfigurationError(f"{name} must be a number, got {raw!r}") from error
    if value <= 0:
        raise ConfigurationError(f"{name} must be greater than zero")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    """Server configuration. Every value has a safe default."""

    tshark_path: str | None
    tshark_timeout: float
    cache_dir: Path
    cache_max_bytes: int
    cache_ttl_seconds: float
    thresholds_path: str | None
    toolsets: str | None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if environ is None else environ
        cache_dir = env.get("PCAPIQ_CACHE_DIR", "").strip()
        cache_mb = _positive_number(env, "PCAPIQ_CACHE_MAX_MB", DEFAULT_CACHE_MAX_MB)
        ttl_hours = _positive_number(env, "PCAPIQ_CACHE_TTL_HOURS", DEFAULT_CACHE_TTL_HOURS)
        return cls(
            tshark_path=env.get("TSHARK_PATH", "").strip() or None,
            tshark_timeout=_positive_number(env, "PCAPIQ_TIMEOUT", DEFAULT_TSHARK_TIMEOUT_SECONDS),
            cache_dir=Path(cache_dir).expanduser() if cache_dir else default_cache_dir(),
            cache_max_bytes=int(cache_mb * 1024 * 1024),
            cache_ttl_seconds=ttl_hours * 3600,
            thresholds_path=env.get("PCAPIQ_THRESHOLDS", "").strip() or None,
            toolsets=env.get("PCAPIQ_TOOLSETS", "").strip() or None,
        )
