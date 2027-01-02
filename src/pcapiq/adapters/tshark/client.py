"""TShark and Capinfos facade. All packet decoding goes through TShark directly."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from functools import lru_cache
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from typing import Any
from uuid import uuid4

from pcapiq.schemas.errors import (
    DependencyTooOldError,
    ExportError,
    TsharkExecutionError,
    ValidationError,
)
from pcapiq.schemas.models import CaptureInfo

from .capture_slice import write_slice
from .executable import find_capinfos, find_tshark
from .parsers import flatten_json_layer, parse_capinfos, parse_field_list
from .runner import IncompleteHandler, ProcessRunner, decryption_environment

MINIMUM_TSHARK_VERSION = (3, 6)
# More than the longest A-MPDU, so a sliced frame keeps its whole aggregate.
SLICE_CONTEXT_FRAMES = 1100
_VERSION_PATTERN = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _ignore(_: str) -> None:
    """Use what could be read. ``capinfos`` and the index report the problem."""


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION_PATTERN.search(text)
    return tuple(int(part) for part in match.groups()) if match else None  # type: ignore[return-value]


@lru_cache(maxsize=8)
def _tshark_version(executable: str, runner: ProcessRunner) -> str:
    output = runner.run([executable, "--version"], label="TShark")
    return output.splitlines()[0].strip() if output else "unknown"


@lru_cache(maxsize=8)
def _available_fields(executable: str, runner: ProcessRunner) -> frozenset[str]:
    return parse_field_list(runner.iter_lines([executable, "-G", "fields"], label="TShark"))


class TsharkClient:
    def __init__(self, runner: ProcessRunner, tshark_path: str | None = None) -> None:
        self._runner = runner
        self._configured_path = tshark_path

    @property
    def executable(self) -> str:
        """Path to a supported TShark; raises if it is missing or too old."""
        path = find_tshark(self._configured_path)
        version = parse_version(_tshark_version(path, self._runner))
        if version is not None and version[:2] < MINIMUM_TSHARK_VERSION:
            minimum = ".".join(str(part) for part in MINIMUM_TSHARK_VERSION)
            raise DependencyTooOldError(
                f"TShark {'.'.join(map(str, version))} is too old; version {minimum} or later is required.",
                details={"tshark_path": path},
            )
        return path

    def version(self) -> str:
        return _tshark_version(find_tshark(self._configured_path), self._runner)

    def available_fields(self) -> frozenset[str]:
        """Every field name this TShark build can extract (cached per executable)."""
        return _available_fields(self.executable, self._runner)

    def info_column_field(self) -> str:
        """Name of the Info column field (renamed between Wireshark 3.x and 4.x)."""
        return "_ws.col.info" if "_ws.col.info" in self.available_fields() else "_ws.col.Info"

    def capinfos(self, capture: CaptureInfo) -> dict[str, Any]:
        command = [find_capinfos(self.executable), "-A", "-M", "-S", str(capture.file_path)]
        problems: list[str] = []
        output = self._runner.run(command, label="Capinfos", on_incomplete=problems.append)
        return {**parse_capinfos(output), "file_problem": problems[0] if problems else None}

    def iter_fields(
        self,
        capture: CaptureInfo,
        fields: list[str],
        display_filter: str | None = None,
        *,
        read_count: int | None = None,
        all_occurrences: bool = False,
        on_incomplete: IncompleteHandler = _ignore,
    ) -> Iterator[dict[str, str]]:
        """Yield one dict per matching packet, keyed by field name.

        ``read_count`` stops TShark after reading that many packets (``-c``),
        which bounds lookups of a known frame number. With
        ``all_occurrences`` repeated fields are comma-joined; otherwise only
        the first occurrence is returned. Put a free-text field last: older
        TShark versions do not escape separators or quotes inside values, so
        rows are split on tabs only, and only the last value may contain one.
        ``on_incomplete`` is called after the last packet when the file is cut
        short or damaged.
        """
        with decryption_environment(capture.decryption_keys) as (key_args, env):
            command = [self.executable, "-n", *key_args, "-r", "-"]
            if read_count is not None:
                command.extend(["-c", str(read_count)])
            if display_filter:
                command.extend(["-Y", display_filter])
            command.extend(["-T", "fields"])
            for field in fields:
                command.extend(["-e", field])
            command.extend(
                [
                    "-E",
                    "header=n",
                    "-E",
                    "separator=/t",
                    "-E",
                    "quote=n",
                    "-E",
                    f"occurrence={'a' if all_occurrences else 'f'}",
                    "-E",
                    "aggregator=,",
                ]
            )
            lines = self._runner.iter_lines(
                command,
                stdin_path=capture.file_path,
                env=env,
                label="TShark",
                hide_reason=bool(capture.decryption_keys),
                on_incomplete=on_incomplete,
            )
            try:
                for line in lines:
                    values = line.rstrip("\n").split("\t", len(fields) - 1)
                    padded = values + [""] * (len(fields) - len(values))
                    yield dict(zip(fields, padded, strict=False))
            finally:
                close = getattr(lines, "close", None)
                if close is not None:
                    close()

    def packet_json(
        self, capture: CaptureInfo, frame_number: int, *, self_contained: bool = False
    ) -> dict[str, dict[str, Any]] | None:
        """Fully dissect one frame; returns ``{layer: {field: value}}`` or None.

        ``self_contained`` states that the frame decodes the same without the
        traffic long before it, so TShark may be given only its neighbourhood.
        """
        if (
            self_contained
            and not capture.decryption_keys
            and frame_number > SLICE_CONTEXT_FRAMES + 1
        ):
            with TemporaryDirectory(prefix="pcapiq-slice-") as directory:
                path = Path(directory) / "slice"
                number = write_slice(capture.file_path, path, frame_number, SLICE_CONTEXT_FRAMES)
                layers = (
                    self._packet_json(replace(capture, file_path=path), number) if number else None
                )
            if layers is not None:
                layers["frame"]["frame.number"] = str(frame_number)
                return layers
        return self._packet_json(capture, frame_number)

    def _packet_json(
        self, capture: CaptureInfo, frame_number: int
    ) -> dict[str, dict[str, Any]] | None:
        with decryption_environment(capture.decryption_keys) as (key_args, env):
            command = [
                self.executable,
                "-n",
                *key_args,
                "-r",
                "-",
                "-c",
                str(frame_number),
                "-Y",
                f"frame.number == {frame_number}",
                "-T",
                "json",
                "--no-duplicate-keys",
            ]
            output = self._runner.run(
                command,
                stdin_path=capture.file_path,
                env=env,
                label="TShark",
                hide_reason=bool(capture.decryption_keys),
                on_incomplete=_ignore,
            )
        if not output.strip():
            return None
        try:
            packets = json.loads(output)
        except json.JSONDecodeError as error:
            raise TsharkExecutionError("TShark returned unreadable JSON") from error
        if not packets:
            return None
        layers = packets[0].get("_source", {}).get("layers", {})
        return {name: flatten_json_layer(value) for name, value in layers.items()}

    def export(
        self,
        capture: CaptureInfo,
        filter_expression: str,
        destination: Path,
        *,
        overwrite: bool,
    ) -> None:
        normalized_filter = filter_expression.strip()
        if not normalized_filter:
            raise ValidationError("filter_expression must not be empty")
        if destination == capture.file_path:
            raise ValidationError("output_path cannot overwrite the source capture")
        if destination.exists() and not overwrite:
            raise ValidationError(f"Output file already exists: {destination}")

        temporary = destination.with_name(
            f".{destination.stem}.{uuid4().hex}.tmp{destination.suffix}"
        )
        try:
            with decryption_environment(capture.decryption_keys) as (key_args, env):
                command = [
                    self.executable,
                    "-n",
                    *key_args,
                    "-r",
                    "-",
                    "-Y",
                    normalized_filter,
                    "-w",
                    "-",
                ]
                try:
                    self._runner.write_to(
                        command,
                        temporary,
                        stdin_path=capture.file_path,
                        env=env,
                        label="TShark export",
                        hide_reason=bool(capture.decryption_keys),
                        on_incomplete=_ignore,
                    )
                except TsharkExecutionError as error:
                    raise ExportError("Filtered export failed", details=error.details) from error
            if not temporary.is_file() or temporary.stat().st_size == 0:
                raise ExportError("TShark finished without creating an output file")
            temporary.replace(destination)
        finally:
            temporary.unlink(missing_ok=True)
