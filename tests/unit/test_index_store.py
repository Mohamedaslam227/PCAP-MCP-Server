"""Index build rules that need crafted TShark output."""

from collections.abc import Iterator
import contextlib
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.index.fields import INDEX_FIELDS
from pcapiq.schemas.models import CaptureInfo

AP, CLIENT, WIRED = "00:11:22:33:44:01", "aa:aa:aa:00:00:01", "00:00:5e:00:01:01"


class FakeTshark:
    def __init__(self, rows: list[dict[str, str]]) -> None:
        self.rows = rows

    def version(self) -> str:
        return "TShark 4.6.0"

    def available_fields(self) -> frozenset[str]:
        return frozenset(field.tshark_field for field in INDEX_FIELDS)

    def iter_fields(self, *_: object, **__: object) -> Iterator[dict[str, str]]:
        empty = {field.tshark_field: "" for field in INDEX_FIELDS}
        for row in self.rows:
            yield {**empty, **row}


class IndexStoreTests(unittest.TestCase):
    def store(self, rows: list[dict[str, str]]) -> SqliteIndexStore:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return SqliteIndexStore(FakeTshark(rows), Path(directory.name), 1 << 30, 3600)  # type: ignore[arg-type]

    capture = CaptureInfo("x", Path("x.pcap"), 1, 0.0, datetime.now(UTC))

    def test_packets_with_several_addresses_are_not_answered_from_the_index(self) -> None:
        # An aggregated (A-MSDU) frame carries one source address per subframe.
        store = self.store(
            [
                {"frame.number": "1", "wlan.ta": AP, "wlan.ra": f"{CLIENT},{CLIENT}"},
                {"frame.number": "2", "wlan.ta": AP, "wlan.sa": f"{AP},{WIRED}"},
            ]
        )
        for index in (store.get(self.capture), store.peek(self.capture)):  # built, then reopened
            assert index is not None
            self.assertEqual(index.multi_valued, {"sa"})
            self.assertFalse(index.answers_exactly(["ta", "sa"]))
            self.assertTrue(index.answers_exactly(["ta", "ra", "bssid"]))

    def test_packets_without_a_readable_time_take_the_time_before(self) -> None:
        times = ("", "5.5", "-1.(1594215296 nanoseconds)", "6.5", "")
        rows = [
            {"frame.number": str(number), "frame.time_epoch": time}
            for number, time in enumerate(times, start=1)
        ]
        with self.store(rows).get(self.capture).connect() as db:
            found = [row[0] for row in db.execute("SELECT time_epoch FROM packets")]
        self.assertEqual(found, [0.0, 5.5, 5.5, 6.5, 6.5])

    def test_two_processes_may_index_the_same_capture(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        rows = [{"frame.number": "1"}]

        def store(tshark: FakeTshark) -> SqliteIndexStore:
            return SqliteIndexStore(tshark, Path(directory.name), 1 << 30, 3600)  # type: ignore[arg-type]

        other = store(FakeTshark(rows))
        reading = contextlib.ExitStack()
        self.addCleanup(reading.close)
        capture = self.capture

        class Slower(FakeTshark):
            def iter_fields(self, *_: object, **__: object) -> Iterator[dict[str, str]]:
                yield from super().iter_fields()
                # The other process finishes first, and is still reading its index.
                reading.enter_context(other.get(capture).connect())

        self.assertEqual(store(Slower(rows)).get(capture).packet_count, 1)
        self.assertEqual(list(Path(directory.name).glob("*.tmp")), [])

    def test_peek_never_builds(self) -> None:
        store = self.store([{"frame.number": "1"}])
        self.assertIsNone(store.peek(self.capture))
        store.get(self.capture)
        self.assertIsNotNone(store.peek(self.capture))


if __name__ == "__main__":
    unittest.main()
