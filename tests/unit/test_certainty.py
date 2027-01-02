"""The limits of what a short capture proves."""

import unittest

from pcapiq.application.services.certainty import lowest_likely_rate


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


if __name__ == "__main__":
    unittest.main()
