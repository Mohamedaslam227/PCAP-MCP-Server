"""Packet lookup rules that need no TShark."""

from decimal import Decimal
import re
import unittest

from pcapiq.application.services.packet_service import _time_range_filter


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


if __name__ == "__main__":
    unittest.main()
