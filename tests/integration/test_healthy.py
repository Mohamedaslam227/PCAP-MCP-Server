"""Healthy clients must raise no alarm, however the capture is cut.

A capture may begin after a client joined, stop while it joins, or miss a frame.
Expected values are documented in tests/fixtures/wifi/README.md. Skipped when
TShark is not installed.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.executable import find_tshark
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.triage_service import TriageService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.errors import DependencyNotFoundError
from pcapiq.schemas.models import CaptureInfo

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wifi"
JOIN_FRAMES = "subtype IN (0, 1, 2, 3, 11) OR eapol_msg IS NOT NULL OR eap_code IS NOT NULL"


def tshark_available() -> bool:
    try:
        find_tshark()
        return True
    except DependencyNotFoundError:
        return False


class CutIndex:
    """An index without some of its packets, as if the capture had not recorded them."""

    damaged_frames = 0
    file_problem = None

    def __init__(self, path: Path) -> None:
        with sqlite3.connect(path) as source:
            self._db = sqlite3.connect(":memory:")
            source.backup(self._db)
        source.close()
        self._db.row_factory = sqlite3.Row

    def get(self, capture: CaptureInfo) -> "CutIndex":
        return self

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        yield self._db

    @contextmanager
    def without(self, where: str, *values: int) -> Iterator[None]:
        self._db.execute("SAVEPOINT cut")
        self._db.execute(f"DELETE FROM packets WHERE {where}", values)
        try:
            yield
        finally:
            self._db.execute("ROLLBACK TO cut")


@unittest.skipUnless(tshark_available(), "TShark is not installed")
class HealthyCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cache = TemporaryDirectory()
        cls.addClassCleanup(cache.cleanup)
        repository = InMemoryCaptureRepository()
        store = SqliteIndexStore(TsharkClient(ProcessRunner(120)), Path(cache.name), 1 << 30, 86400)
        CaptureService(repository, CaptureFileSystem()).load(
            str(FIXTURES / "wifi_healthy.pcap"), "healthy"
        )
        cls.index = CutIndex(store.get(repository.get("healthy")).path)
        parts = (repository, cls.index, load_thresholds(None))
        cls.wifi = WifiService(*parts)
        cls.connection = ConnectionService(*parts)
        cls.triage = TriageService(
            repository,
            cls.index,
            cls.wifi,
            cls.connection,
            AirtimeService(*parts),
            RoamingService(*parts),
        )

    def alarms(self) -> list[str]:
        problems = self.triage.diagnose("healthy", 100)["problems"]
        return [item["title"] for item in problems if item["severity"] != "info"]

    def outcome(self, number: int) -> dict:
        return self.connection.diagnose("healthy", f"ea:ea:ea:00:00:{number:02x}")

    def test_whole_capture(self) -> None:
        result = self.triage.diagnose("healthy")
        self.assertEqual(self.alarms(), [])
        self.assertEqual(
            result["checked"]["connection_attempts"],
            {"connected": 4, "failed": 0, "incomplete": 2},
        )
        limits = " ".join(result["limits"])
        self.assertIn("1 client(s) retransmitted more than 10%", limits)
        self.assertIn("1 client(s) were already connected", limits)
        self.assertIn("2 connection attempt(s) have no visible ending", limits)

    def test_a_missed_message_4_is_not_a_failure(self) -> None:
        for number in (3, 4):
            with self.subTest(client=number):
                attempt = self.outcome(number)["attempts"][0]
                self.assertEqual(attempt["outcome"], "connected")
                self.assertIn("missed some frames of: key_handshake", attempt["diagnosis"])

    def test_a_login_cut_off_by_the_end_suggests_no_cause(self) -> None:
        for number, step in ((6, "key_handshake"), (7, "eap")):
            with self.subTest(client=number):
                result = self.outcome(number)
                self.assertEqual(result["findings"], [])
                attempt = result["attempts"][0]
                self.assertEqual(attempt["outcome"], "incomplete")
                self.assertIn(f"during {step}", attempt["diagnosis"])
                text = str(attempt["steps"])
                self.assertNotIn("passphrase", text)
                self.assertNotIn("certificate", text)

    def test_no_alarm_wherever_the_capture_starts_or_stops(self) -> None:
        with self.index.connect() as db:
            last = db.execute("SELECT MAX(number) FROM packets").fetchone()[0]
        for frame in range(1, last + 1):
            for cut in ("number < ?", "number > ?"):
                with self.subTest(cut=cut, frame=frame), self.index.without(cut, frame):
                    self.assertEqual(self.alarms(), [])

    def test_no_alarm_when_any_one_connection_frame_is_missed(self) -> None:
        with self.index.connect() as db:
            rows = db.execute(f"SELECT number FROM packets WHERE {JOIN_FRAMES}").fetchall()
        self.assertGreater(len(rows), 30)
        for (frame,) in rows:
            with self.subTest(frame=frame), self.index.without("number = ?", frame):
                self.assertEqual(self.alarms(), [])


if __name__ == "__main__":
    unittest.main()
