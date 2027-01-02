"""Packet lookup rules that need no TShark."""

from decimal import Decimal
import re
import unittest

from pcapiq.application.services.packet_service import PacketService, _time_range_filter
from pcapiq.schemas.errors import ValidationError


class TimeRangeFilterTests(unittest.TestCase):
    def test_frames_at_the_reported_boundaries_are_included(self) -> None:
        # Nanosecond timestamps lose up to about 0.1 microseconds as floats.
        for text in ("1553273166.028864512", "1610403138.195357799", "1734500000.084000000"):
            with self.subTest(text):
                reported = float(text)
                first, last = re.findall(
                    r"[\d.]+$|(?<=>= )[\d.]+", _time_range_filter(reported, reported)
                )
                self.assertLessEqual(Decimal(first), Decimal(text))
                self.assertGreaterEqual(Decimal(last), Decimal(text))
                self.assertLess(Decimal(last) - Decimal(first), Decimal("0.000001"))


class ExtremeNumberTests(unittest.TestCase):
    def test_numbers_tshark_cannot_read_are_refused(self) -> None:
        service = PacketService(None, None, None)  # type: ignore[arg-type]
        for number in (0, -1, 2**31, 10**25):
            for call in (
                lambda value: service.dissect("x", value),
                lambda value: service.related("x", value),
                lambda value: service.flow("x", "tcp", value - 1 if value < 1 else value),
            ):
                with self.subTest(number=number), self.assertRaises(ValidationError):
                    call(number)


if __name__ == "__main__":
    unittest.main()
