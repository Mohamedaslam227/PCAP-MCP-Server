"""What a short or cut capture can and cannot prove.

A capture may be too short to judge a rate. It may also stop, or miss a frame,
before the answer to a question arrives. Findings ask here first, so that a
healthy network is not blamed for what the capture failed to record.
"""

from __future__ import annotations

from collections.abc import Sequence
from math import sqrt
import sqlite3

# Normal quantile for a 95% confidence interval.
Z_95 = 1.96
# An AP or client that is still waiting repeats itself or gives up within this time.
ANSWER_TIMEOUT_SECONDS = 5.0
# One repeat is normal. The third time, the same message is clearly not getting through.
UNANSWERED_REPEATS = 3
# Closer together than this, it is one message sent again by the radio, not asked again.
MINIMUM_REPEAT_SECONDS = 0.02
# What tells one connection message from another.
MESSAGE_COLUMNS = ("ta", "subtype", "auth_seq", "eapol_msg", "dhcp_type")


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


def went_unanswered(rows: Sequence[sqlite3.Row], last_heard: float | None) -> bool:
    """True when the capture shows that the last of these messages got no answer.

    ``last_heard`` is when the capture last heard the AP. False when the capture
    may simply have stopped first, for example two milliseconds after the message,
    or have missed the answer.
    """
    last = rows[-1]
    waited = last_heard is not None and last_heard - last["time_epoch"] >= ANSWER_TIMEOUT_SECONDS
    if last["eap_code"] is not None:
        return waited  # EAP messages of one login look alike, so repeats cannot be counted
    times = 0
    previous = None
    for row in rows:
        if any(row[column] != last[column] for column in MESSAGE_COLUMNS):
            continue
        if previous is None or row["time_epoch"] - previous >= MINIMUM_REPEAT_SECONDS:
            times += 1
        previous = row["time_epoch"]
    if last["eapol_msg"] is not None and times == 1:
        # An AP that rejects a message starts over. It did not, so the capture missed something.
        return False
    return waited or times >= UNANSWERED_REPEATS


def accepted_silently(rows: Sequence[sqlite3.Row], last_heard: float | None) -> bool:
    """True when only message 4 of a key handshake is missing and the AP did not ask again.

    An AP repeats message 3 within a second until message 4 arrives. If it stays on
    the air and does not, message 4 reached it and only the capture missed it.
    """
    last = rows[-1]
    return (
        last["eapol_msg"] == 3
        and last_heard is not None
        and last_heard - last["time_epoch"] >= ANSWER_TIMEOUT_SECONDS
        and sum(row["eapol_msg"] == 3 for row in rows) < UNANSWERED_REPEATS
    )


def last_heard(db: sqlite3.Connection, bssid: str | None) -> float | None:
    """When this AP or one of its clients was last heard."""
    row = db.execute("SELECT MAX(time_epoch) FROM packets WHERE bssid = ?", (bssid,)).fetchone()
    return row[0] if row else None
