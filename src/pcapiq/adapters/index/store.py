"""SQLite capture index: one TShark pass per capture, reused by every analysis.

Each capture file gets one index file, named ``<capture-name>-<key>.sqlite``.
The key covers the capture's resolved path, size, modification time, the
TShark version, and ``INDEX_VERSION``, so a changed file, a Wireshark upgrade,
or a schema change rebuilds it automatically.

Disk usage is bounded three ways:

* **Age:** an index is deleted once it is older than the time-to-live
  (default 24 hours, counted from when it was built). Expired indexes are
  removed when the server starts, every hour while it runs, and whenever one
  is looked up.
* **Size:** the oldest indexes are deleted when the cache exceeds its limit.
* **Unload:** unloading the last capture that uses a file deletes its index.

Indexes built with decryption keys contain decrypted metadata; they are
written to a private per-process temporary directory and deleted when the
server exits.
"""

from __future__ import annotations

import atexit
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
from threading import Event, Lock, Thread
import time
from uuid import uuid4

from pcapiq.adapters.tshark import TsharkClient
from pcapiq.schemas.models import CaptureInfo

from .fields import INDEX_FIELDS, LOOKUP_COLUMNS, to_float

INDEX_VERSION = 9
BATCH_SIZE = 5000
INDEXED_COLUMNS = ("bssid", "ta", "ra", "subtype", "time_epoch")
PURGE_INTERVAL_SECONDS = 3600.0
_UNSAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]+")

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class CaptureIndex:
    path: Path
    packet_count: int
    columns_present: frozenset[str]
    built_at: str
    build_seconds: float | None = None
    multi_valued: frozenset[str] = frozenset()
    damaged_frames: int = 0  # flagged by the radio as received with a wrong checksum
    file_problem: str | None = None  # why the file could not be read to its end

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a read-only connection; rows behave like dicts."""
        connection = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()

    def has(self, column: str) -> bool:
        """True when the installed TShark could extract this column."""
        return column in self.columns_present

    def answers_exactly(self, columns: Iterable[str]) -> bool:
        """True when matching on these columns finds the same packets as TShark.

        False if the installed TShark could not extract one of them, or if some
        packet held several different values and the index kept only the first.
        """
        return all(self.has(column) and column not in self.multi_valued for column in columns)


def cache_usage(cache_dir: Path) -> tuple[int, int]:
    """Return (index file count, total bytes) in a cache directory."""
    files = list(cache_dir.glob("*.sqlite")) if cache_dir.is_dir() else []
    return len(files), sum(_size(item) for item in files)


def clear_cache(cache_dir: Path, older_than_seconds: float | None = None) -> tuple[int, int]:
    """Delete index files (all, or those built longer ago than the limit).

    Returns (files deleted, bytes freed). Files in use are skipped.
    """
    if not cache_dir.is_dir():
        return 0, 0
    now = time.time()
    deleted = freed = 0
    for item in [*cache_dir.glob("*.sqlite"), *cache_dir.glob("*.tmp")]:
        try:
            stat = item.stat()
            if older_than_seconds is not None and now - stat.st_mtime < older_than_seconds:
                continue
            item.unlink()
        except OSError:
            continue  # in use by another process, or already gone
        deleted += 1
        freed += stat.st_size
    return deleted, freed


def _size(item: Path) -> int:
    try:
        return item.stat().st_size
    except OSError:
        return 0


class SqliteIndexStore:
    def __init__(
        self,
        tshark: TsharkClient,
        cache_dir: Path,
        max_bytes: int,
        ttl_seconds: float,
    ) -> None:
        self._tshark = tshark
        self._cache_dir = cache_dir
        self._max_bytes = max_bytes
        self._ttl_seconds = ttl_seconds
        self._locks: dict[str, Lock] = {}
        self._locks_guard = Lock()
        self._private_dir: Path | None = None
        self._stop = Event()
        self._purger: Thread | None = None

    def start_maintenance(self) -> None:
        """Delete expired indexes now, then every hour in a background thread."""
        self.purge_expired()
        if self._purger is None:
            self._purger = Thread(target=self._purge_loop, name="index-purge", daemon=True)
            self._purger.start()
            atexit.register(self._stop.set)

    def purge_expired(self) -> int:
        """Delete every index older than the time-to-live. Returns files deleted."""
        deleted = 0
        for directory in (self._cache_dir, self._private_dir):
            if directory is not None:
                count, freed = clear_cache(directory, older_than_seconds=self._ttl_seconds)
                if count:
                    logger.info("Deleted %d expired index file(s), %d bytes", count, freed)
                deleted += count
        return deleted

    def _purge_loop(self) -> None:
        while not self._stop.wait(PURGE_INTERVAL_SECONDS):
            try:
                self.purge_expired()
            except Exception:  # never let maintenance kill the server
                logger.warning("Index cleanup failed", exc_info=True)

    def get(self, capture: CaptureInfo) -> CaptureIndex:
        path = self._path_for(capture)
        with self._lock_for(path.name):
            existing = self._open_existing(path)
            if existing is not None:
                return existing
            return self._build(capture, path)

    def peek(self, capture: CaptureInfo) -> CaptureIndex | None:
        """Return the index only if it is ready now; never build it or wait for a build."""
        path = self._path_for(capture)
        lock = self._lock_for(path.name)
        if not lock.acquire(blocking=False):
            return None
        try:
            return self._open_existing(path)
        finally:
            lock.release()

    def discard(self, capture: CaptureInfo) -> bool:
        """Delete the index for this capture, if one exists. True when deleted."""
        path = self._path_for(capture)
        with self._lock_for(path.name):
            try:
                path.unlink()
            except FileNotFoundError:
                return False
            except OSError:
                logger.warning("Could not delete index %s", path, exc_info=True)
                return False
        logger.info("Deleted index for %s", capture.capture_id)
        return True

    def _path_for(self, capture: CaptureInfo) -> Path:
        stem = _UNSAFE_NAME.sub("_", capture.file_path.stem)[:60] or "capture"
        return self._directory_for(capture) / f"{stem}-{self._key(capture)}.sqlite"

    def _key(self, capture: CaptureInfo) -> str:
        identity = [
            INDEX_VERSION,
            str(capture.file_path),
            capture.file_size,
            capture.modified_time,
            self._tshark.version(),
            # Keys are never hashed into a persistent name: decrypted indexes
            # live in the private directory, keyed by capture revision.
            [capture.capture_id, capture.revision] if capture.decryption_keys else None,
        ]
        return hashlib.sha256(json.dumps(identity).encode("utf-8")).hexdigest()[:16]

    def _directory_for(self, capture: CaptureInfo) -> Path:
        if not capture.decryption_keys:
            self._cache_dir.mkdir(parents=True, exist_ok=True)
            return self._cache_dir
        if self._private_dir is None:
            self._private_dir = Path(tempfile.mkdtemp(prefix="pcapiq-index-"))
            atexit.register(shutil.rmtree, self._private_dir, True)
        return self._private_dir

    def _lock_for(self, key: str) -> Lock:
        with self._locks_guard:
            return self._locks.setdefault(key, Lock())

    def _open_existing(self, path: Path) -> CaptureIndex | None:
        if not path.is_file():
            return None
        try:
            connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
            try:
                meta = dict(connection.execute("SELECT key, value FROM meta").fetchall())
            finally:
                connection.close()
            if int(meta.get("index_version", -1)) != INDEX_VERSION:
                path.unlink(missing_ok=True)
                return None
            if time.time() - path.stat().st_mtime >= self._ttl_seconds:
                # Expired: delete and rebuild, so no index outlives its time-to-live.
                path.unlink(missing_ok=True)
                return None
            return CaptureIndex(
                path=path,
                packet_count=int(meta["packet_count"]),
                columns_present=frozenset(json.loads(meta["columns_present"])),
                built_at=meta["built_at"],
                multi_valued=frozenset(json.loads(meta["multi_valued"])),
                damaged_frames=int(meta["damaged_frames"]),
                file_problem=meta["file_problem"] or None,
            )
        except (sqlite3.Error, KeyError, ValueError, OSError):
            logger.warning("Discarding unreadable capture index %s", path, exc_info=True)
            path.unlink(missing_ok=True)
            return None

    def _build(self, capture: CaptureInfo, path: Path) -> CaptureIndex:
        started = time.perf_counter()
        available = self._tshark.available_fields()
        resolved = [(field, field.resolve(available)) for field in INDEX_FIELDS]
        extracted = [(field, name) for field, name in resolved if name is not None]
        columns_present = sorted(field.column for field, _ in extracted)
        temporary = path.with_name(f"{path.stem}.{uuid4().hex}.tmp")

        connection = sqlite3.connect(temporary)
        try:
            connection.execute("PRAGMA journal_mode=OFF")
            connection.execute("PRAGMA synchronous=OFF")
            column_sql = ", ".join(f"{field.column} {field.sql_type}" for field in INDEX_FIELDS)
            connection.execute(f"CREATE TABLE packets ({column_sql})")
            connection.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")

            insert = (
                f"INSERT OR REPLACE INTO packets ({', '.join(f.column for f, _ in extracted)}) "
                f"VALUES ({', '.join('?' for _ in extracted)})"
            )
            batch: list[tuple[object, ...]] = []
            packet_count = 0
            single_valued = {
                field.column: name for field, name in extracted if field.column in LOOKUP_COLUMNS
            }
            multi_valued: set[str] = set()
            problems: list[str] = []
            time_text = "0"
            for row in self._tshark.iter_fields(
                capture,
                [name for _, name in extracted],
                all_occurrences=True,
                on_incomplete=problems.append,
            ):
                if not row["frame.number"].isdigit():
                    continue  # not a packet row; a NULL key would invent a frame number
                repeated = [
                    column
                    for column, name in single_valued.items()
                    if "," in row[name] and len(set(row[name].split(","))) > 1
                ]
                for column in repeated:
                    multi_valued.add(column)
                    del single_valued[column]
                # Some packets have no readable time. Every analysis needs one.
                if to_float(row["frame.time_epoch"]) is None:
                    row["frame.time_epoch"] = time_text
                time_text = row["frame.time_epoch"]
                batch.append(tuple(field.convert(row[name]) for field, name in extracted))
                packet_count += 1
                if len(batch) >= BATCH_SIZE:
                    connection.executemany(insert, batch)
                    batch.clear()
            if batch:
                connection.executemany(insert, batch)

            for column in INDEXED_COLUMNS:
                connection.execute(f"CREATE INDEX idx_{column} ON packets ({column})")

            # Diagnosis reads this view. Without damaged frames it costs nothing.
            damaged_frames = connection.execute(
                "SELECT COUNT(*) FROM packets WHERE damaged"
            ).fetchone()[0]
            connection.execute(
                "CREATE VIEW intact_packets AS SELECT * FROM packets"
                + (" WHERE damaged IS NOT 1" if damaged_frames else "")
            )

            built_at = datetime.now(UTC).isoformat()
            connection.executemany(
                "INSERT INTO meta (key, value) VALUES (?, ?)",
                [
                    ("index_version", str(INDEX_VERSION)),
                    ("packet_count", str(packet_count)),
                    ("columns_present", json.dumps(columns_present)),
                    ("multi_valued", json.dumps(sorted(multi_valued))),
                    ("built_at", built_at),
                    ("damaged_frames", str(damaged_frames)),
                    ("file_problem", problems[0] if problems else ""),
                    ("tshark_version", self._tshark.version()),
                    ("source_file", capture.file_path.name),
                ],
            )
            connection.commit()
        except BaseException:
            connection.close()
            temporary.unlink(missing_ok=True)
            raise
        connection.close()
        try:
            os.replace(temporary, path)
        except PermissionError:
            # Another PcapIQ process built the same index and has it open (Windows).
            temporary.unlink(missing_ok=True)
            existing = self._open_existing(path)
            if existing is None:
                raise
            return existing
        self._enforce_cache_limit(keep=path)

        elapsed = time.perf_counter() - started
        logger.info("Indexed %s: %d packets in %.1fs", capture.capture_id, packet_count, elapsed)
        return CaptureIndex(
            path=path,
            packet_count=packet_count,
            columns_present=frozenset(columns_present),
            built_at=built_at,
            build_seconds=round(elapsed, 3),
            multi_valued=frozenset(multi_valued),
            damaged_frames=damaged_frames,
            file_problem=problems[0] if problems else None,
        )

    def _enforce_cache_limit(self, keep: Path) -> None:
        """Delete the oldest indexes until the cache fits its size limit."""
        if keep.parent != self._cache_dir:
            return
        files = sorted(
            (item for item in self._cache_dir.glob("*.sqlite") if item != keep),
            key=lambda item: item.stat().st_mtime,
        )
        total = sum(item.stat().st_size for item in files) + keep.stat().st_size
        for item in files:
            if total <= self._max_bytes:
                break
            try:
                size = item.stat().st_size
                item.unlink()
                total -= size
            except OSError:
                continue  # in use by another process; try the next one
