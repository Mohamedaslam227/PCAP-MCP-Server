"""TsharkClient row parsing, with TShark's output faked."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
import unittest
from unittest.mock import patch

from pcapiq.adapters.tshark import TsharkClient
from pcapiq.schemas.models import CaptureInfo


class FakeRunner:
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines

    def iter_lines(self, command: list[str], **_: object) -> Iterator[str]:
        yield from self.lines


class FieldRowTests(unittest.TestCase):
    def rows(self, lines: list[str]) -> list[dict[str, str]]:
        client = TsharkClient(FakeRunner(lines))  # type: ignore[arg-type]
        capture = CaptureInfo("x", Path("x.pcap"), 1, 0.0, datetime.now(UTC))
        with patch.object(TsharkClient, "executable", "tshark"):
            return list(client.iter_fields(capture, ["frame.number", "wlan.bssid", "info"]))

    def test_quotes_and_tabs_in_the_last_field_cannot_shift_or_merge_rows(self) -> None:
        # Devices choose SSIDs, and older TShark versions do not escape them.
        rows = self.rows(['1\tap\tSSID="foo""\n', '2\tap\t"\n', "3\tap\ta\tb\n", "4\t\t\n"])
        self.assertEqual([row["frame.number"] for row in rows], ["1", "2", "3", "4"])
        self.assertEqual([row["info"] for row in rows], ['SSID="foo""', '"', "a\tb", ""])

    def test_missing_trailing_fields_are_empty(self) -> None:
        self.assertEqual(self.rows(["7\n"]), [{"frame.number": "7", "wlan.bssid": "", "info": ""}])


if __name__ == "__main__":
    unittest.main()
