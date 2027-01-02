"""Count false alarms on healthy captures that are cut short or incomplete.

    python benchmarks/cuts.py                    # about a minute
    python benchmarks/cuts.py --json FILE
    PYTHONPATH=/path/to/other/pcapiq/src python benchmarks/cuts.py

Every connection in these captures succeeds, and nothing else is wrong with them,
so a warning or critical problem is a false alarm. Each capture is indexed once.
Then packets are taken out of a copy of the index, as if they had not been
recorded, and ``diagnose_capture`` runs on the rest:

* start: the capture begins at a later frame, for example after the login
* stop: it ends at an earlier frame, for example during the login
* missed: one frame of a login was not received
* short: only 50 frames in a row, where a few retries are a high percentage
"""

from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
from typing import Any

from expected import PUBLIC
from run import FIXTURES, download, table

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.triage_service import TriageService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds

KINDS = ("start", "stop", "missed", "short")
SHORT_FRAMES = 50
MAX_CUTS = 400  # of one kind in one capture
LOGIN = (
    "subtype IN (0, 1, 2, 3, 11) OR eapol_msg IS NOT NULL OR eap_code IS NOT NULL "
    "OR dhcp_type IS NOT NULL"
)


class CutIndex:
    """A copy of an index that can be searched with some packets left out."""

    damaged_frames = 0
    file_problem = None

    def __init__(self, path: Path) -> None:
        self._db = sqlite3.connect(":memory:", isolation_level=None)
        source = sqlite3.connect(path)
        source.backup(self._db)
        source.close()
        self._db.row_factory = sqlite3.Row

    def get(self, _: Any) -> CutIndex:
        return self

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        yield self._db

    @contextmanager
    def without(self, where: str, values: tuple[int, ...]) -> Iterator[None]:
        self._db.execute("BEGIN")
        self._db.execute(f"DELETE FROM packets WHERE {where}", values)
        try:
            yield
        finally:
            self._db.execute("ROLLBACK")


def cuts(db: sqlite3.Connection) -> Iterator[tuple[str, str, tuple[int, ...]]]:
    """(kind, which packets to leave out, values) for every cut."""
    last = db.execute("SELECT MAX(number) FROM packets").fetchone()[0]
    step = max(1, last // MAX_CUTS)
    for frame in range(2, last + 1, step):
        yield "start", "number < ?", (frame,)
    for frame in range(1, last, step):
        yield "stop", "number > ?", (frame,)
    for (frame,) in db.execute(f"SELECT number FROM packets WHERE {LOGIN}").fetchall():
        yield "missed", "number = ?", (frame,)
    for frame in range(1, last - SHORT_FRAMES + 2, step):
        yield "short", "number < ? OR number >= ?", (frame, frame + SHORT_FRAMES)


def measure(path: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        repository = InMemoryCaptureRepository()
        store = SqliteIndexStore(TsharkClient(ProcessRunner(120)), Path(folder), 1 << 30, 86400)
        CaptureService(repository, CaptureFileSystem()).load(str(path), "capture")
        index = CutIndex(store.get(repository.get("capture")).path)
    parts: Any = (
        SimpleNamespace(get=lambda _: SimpleNamespace(capture_id="capture", decryption_keys=())),
        index,
        load_thresholds(None),
    )
    triage = TriageService(
        *parts[:2],
        WifiService(*parts),
        ConnectionService(*parts),
        AirtimeService(*parts),
        RoamingService(*parts),
    )
    tried, wrong, examples = Counter[str](), Counter[str](), {}
    with index.connect() as db:
        todo = list(cuts(db))
    for kind, where, values in todo:
        with index.without(where, values):
            problems = triage.diagnose("capture", 1000)["problems"]
        alarms = [item["title"] for item in problems if item["severity"] != "info"]
        tried[kind] += 1
        if alarms:
            wrong[kind] += 1
            examples.setdefault(kind, {"cut": list(values), "alarm": alarms[0]})
    return {"capture": path.name, "cuts": tried, "false_alarms": wrong, "examples": examples}


def main() -> int:
    parser = argparse.ArgumentParser(description="Count false alarms on cut captures.")
    parser.add_argument("--json", type=Path, help="also save the results here")
    parser.add_argument("--skip-public", action="store_true", help="do not download captures")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        paths = [FIXTURES / "wifi_healthy.pcap"]
        if not options.skip_public:
            paths += [
                download(Path(name), capture, str(expected["sha256"]))
                for capture, expected in PUBLIC.items()
            ]
        with ProcessPoolExecutor(4) as pool:
            rows = list(pool.map(measure, paths))

    def cells(row: dict[str, Any]) -> list[str]:
        return [f"{row['false_alarms'][kind]} of {row['cuts'][kind]}" for kind in KINDS]

    total = {
        "capture": "**Total**",
        "cuts": sum((row["cuts"] for row in rows), Counter()),
        "false_alarms": sum((row["false_alarms"] for row in rows), Counter()),
    }
    headers = ["False alarms in", "Starts late", "Stops early", "Misses a frame", "50 frames only"]
    print(table(headers, [[row["capture"], *cells(row)] for row in [*rows, total]]))
    for row in rows:
        for kind, example in row["examples"].items():
            print(f"\n{row['capture']}, {kind} {example['cut']}: {example['alarm']}")
    if options.json:
        options.json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    return 1 if total["false_alarms"] else 0


if __name__ == "__main__":
    sys.exit(main())
