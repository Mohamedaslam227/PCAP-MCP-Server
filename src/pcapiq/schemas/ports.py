"""External capability contracts required by application services."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager
from pathlib import Path
import sqlite3
from typing import Any, Protocol

from .models import CaptureInfo


class CaptureFileGateway(Protocol):
    def validate_input(self, file_path: str) -> Path: ...

    def validate_output(self, output_path: str) -> Path: ...


class PacketAnalyzer(Protocol):
    def capinfos(self, capture: CaptureInfo) -> dict[str, Any]: ...

    def info_column_field(self) -> str: ...

    def iter_fields(
        self,
        capture: CaptureInfo,
        fields: list[str],
        display_filter: str | None = None,
        *,
        read_count: int | None = None,
        all_occurrences: bool = False,
        on_incomplete: Callable[[str], None] = ...,
    ) -> Iterator[dict[str, str]]: ...

    def packet_json(
        self, capture: CaptureInfo, frame_number: int, *, self_contained: bool = False
    ) -> dict[str, dict[str, Any]] | None: ...

    def export(
        self,
        capture: CaptureInfo,
        filter_expression: str,
        destination: Path,
        *,
        overwrite: bool,
    ) -> None: ...


class PacketIndex(Protocol):
    packet_count: int
    damaged_frames: int
    file_problem: str | None

    def connect(self) -> AbstractContextManager[sqlite3.Connection]: ...

    def has(self, column: str) -> bool: ...

    def answers_exactly(self, columns: Iterable[str]) -> bool: ...


class PacketIndexProvider(Protocol):
    def get(self, capture: CaptureInfo) -> PacketIndex: ...

    def peek(self, capture: CaptureInfo) -> PacketIndex | None: ...

    def discard(self, capture: CaptureInfo) -> bool: ...
