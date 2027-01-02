"""A capture index filled by hand, for tests that need no TShark."""

from collections.abc import Iterator
from contextlib import contextmanager
import sqlite3

from pcapiq.adapters.index.fields import INDEX_FIELDS
from pcapiq.schemas.models import CaptureInfo


class FakeIndex:
    damaged_frames = 0
    file_problem = None

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        columns = ", ".join(f"{field.column} {field.sql_type}" for field in INDEX_FIELDS)
        self.db.execute(f"CREATE TABLE packets ({columns})")
        self.db.execute("CREATE VIEW intact_packets AS SELECT * FROM packets")

    def add(self, **values: object) -> None:
        self.db.execute(
            f"INSERT INTO packets ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
            tuple(values.values()),
        )

    def get(self, capture: CaptureInfo) -> "FakeIndex":
        return self

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        yield self.db
