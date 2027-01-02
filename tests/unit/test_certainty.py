"""The limits of what a short capture proves."""

from typing import Any
import unittest

from pcapiq.application.services.certainty import (
    MESSAGE_COLUMNS,
    accepted_silently,
    is_copy,
    lowest_likely_rate,
    went_unanswered,
)

AP, CLIENT = "00:11:22:33:44:01", "aa:aa:aa:00:00:01"


def message(at: float, **values: Any) -> dict[str, Any]:
    return dict.fromkeys((*MESSAGE_COLUMNS, "eap_code", "seq")) | {"time_epoch": at} | values


def key(at: float, number: int) -> dict[str, Any]:
    return message(at, ta=AP if number % 2 else CLIENT, subtype=0x28, eapol_msg=number)


class LowestLikelyRateTests(unittest.TestCase):
    def test_known_values_of_the_wilson_interval(self) -> None:
        for hits, samples, expected in ((3, 20, 0.0524), (30, 100, 0.2189), (300, 2000, 0.135)):
            with self.subTest(hits=hits, samples=samples):
                self.assertAlmostEqual(
                    lowest_likely_rate(hits / samples, samples), expected, places=4
                )

    def test_more_frames_make_the_same_rate_more_certain(self) -> None:
        lowest = [lowest_likely_rate(0.15, samples) for samples in (20, 100, 1000, 100_000)]
        self.assertEqual(lowest, sorted(lowest))
        self.assertAlmostEqual(lowest[-1], 0.15, places=2)

    def test_extremes_stay_between_zero_and_the_rate(self) -> None:
        self.assertEqual(lowest_likely_rate(0.0, 0), 0.0)
        self.assertEqual(lowest_likely_rate(0.0, 50), 0.0)
        self.assertLess(lowest_likely_rate(1.0, 20), 1.0)


class UnansweredTests(unittest.TestCase):
    def check(self, rows: list[dict[str, Any]], heard: float, expected: bool) -> None:
        self.assertIs(went_unanswered(rows, heard), expected)  # type: ignore[arg-type]

    def test_wrong_passphrase_is_still_found(self) -> None:
        started_over = [key(0.0, 1), key(0.01, 2), key(1.0, 1), key(1.01, 2)]
        self.check(started_over, 10.0, True)  # the AP started over, then went quiet
        self.check([*started_over, key(2.0, 1), key(2.01, 2)], 2.1, True)  # three times

    def test_capture_that_stops_too_soon_proves_nothing(self) -> None:
        self.check([key(0.0, 1), key(0.01, 2)], 0.5, False)
        self.check([key(0.0, 1), key(0.01, 2), key(1.0, 1), key(1.01, 2)], 1.1, False)

    def test_handshake_that_never_starts_over_was_missed_not_rejected(self) -> None:
        self.check([key(0.0, 1), key(0.01, 2)], 60.0, False)

    def test_radio_retries_are_one_message(self) -> None:
        ask = {"ta": CLIENT, "subtype": 0x0B, "auth_seq": 1}
        self.check([message(at, **ask) for at in (0.0, 0.002, 0.005)], 0.1, False)
        self.check([message(at, **ask) for at in (0.0, 0.2, 0.4)], 0.5, True)

    def test_a_frame_heard_by_two_adapters_is_one_message(self) -> None:
        first, second = key(0.0, 1) | {"seq": 7}, key(1.0, 1) | {"seq": 8}
        echo = {"time_epoch": 0.03}
        for other, expected in ((first, False), (second, True)):
            rows = [first, first | echo, second, other | {"time_epoch": 1.03}]
            self.check(rows, 1.1, not expected)
            self.assertIs(is_copy(rows[3], rows[2]), expected)  # type: ignore[arg-type]
        self.assertFalse(is_copy(key(0.0, 1) | {"seq": 0}, key(0.03, 1) | {"seq": 0}))  # type: ignore[arg-type]

    def test_eap_needs_a_long_silence(self) -> None:
        login = [message(at, ta=CLIENT, subtype=0x28, eap_code=2) for at in (0.0, 0.1, 0.2)]
        self.check(login, 0.3, False)
        self.check(login, 10.0, True)

    def test_message_3_sent_once_was_accepted(self) -> None:
        once = [key(0.0, 1), key(0.01, 2), key(0.02, 3)]
        again = [*once, key(1.0, 3), key(2.0, 3)]
        for rows, heard, expected in ((once, 0.1, False), (once, 10.0, True), (again, 10.0, False)):
            self.assertIs(accepted_silently(rows, heard), expected)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
