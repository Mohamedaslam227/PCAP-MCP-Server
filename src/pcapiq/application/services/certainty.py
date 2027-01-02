"""What a short or cut capture can and cannot prove.

A capture may be too short to judge a rate. It may also stop, or miss a frame,
before the answer to a question arrives. Findings ask here first, so that a
healthy network is not blamed for what the capture failed to record.
"""

from __future__ import annotations

from math import sqrt

# Normal quantile for a 95% confidence interval.
Z_95 = 1.96


def lowest_likely_rate(rate: float, samples: int) -> float:
    """The lower end of the 95% Wilson interval: the rate is very unlikely to be below it.

    Three retries in 20 frames are 15%, but the true rate may well be 5%. Three
    hundred in 2,000 are also 15%, and there it is at least 13%.
    """
    if samples <= 0:
        return 0.0
    square = Z_95**2
    centre = rate + square / (2 * samples)
    margin = Z_95 * sqrt(rate * (1 - rate) / samples + square / (4 * samples**2))
    return max(0.0, (centre - margin) / (1 + square / samples))
