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
# A sender reuses a sequence number after 4,096 frames, which takes longer than this.
SAME_FRAME_SECONDS = 0.5
# What tells one connection message from another.
MESSAGE_COLUMNS = ("ta", "subtype", "auth_seq", "eapol_msg", "dhcp_type")

# Reasons an AP gives when the key handshake failed.
HANDSHAKE_REASONS = frozenset({2, 14, 15, 23})
# Inactivity, or the client leaving: the client had been let in.
LEFT_IDLE = frozenset({3, 4, 8})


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
    waited = _waited(rows[-1], last_heard)
    if rows[-1]["eap_code"] is not None:
        return waited  # EAP messages of one login look alike, so repeats cannot be counted
    times = _times_sent(rows)
    return times >= UNANSWERED_REPEATS or (waited and times > 1)


def gave_up(
    rows: Sequence[sqlite3.Row], disconnect: sqlite3.Row | None, *, by_ap: bool = False
) -> bool:
    """True when a client that was disconnected, or that tried again, was stuck at this step.

    The same happens to a healthy client whose last connection frame the capture
    missed: it works for a while, and then leaves. ``disconnect`` is None when the
    client tried again, and ``by_ap`` says who ended the connection.
    """
    last = rows[-1]
    if last["eap_code"] is not None or _times_sent(rows) > 1:
        return True
    if disconnect is None:
        return False
    if last["eapol_msg"] is not None and disconnect["reason_code"] in HANDSHAKE_REASONS:
        return True
    # After message 3 the AP has already accepted the client's key.
    soon = 0 <= disconnect["time_epoch"] - last["time_epoch"] < ANSWER_TIMEOUT_SECONDS
    return by_ap and soon and last["eapol_msg"] != 3 and disconnect["reason_code"] not in LEFT_IDLE


def accepted_silently(rows: Sequence[sqlite3.Row], last_heard: float | None) -> bool:
    """True when only message 4 of a key handshake is missing and the AP stopped asking.

    An AP repeats message 3 within a second until message 4 arrives. If it stays on
    the air and does not, message 4 reached it and only the capture missed it.
    """
    return (
        rows[-1]["eapol_msg"] == 3
        and _waited(rows[-1], last_heard)
        and _times_sent(rows) < UNANSWERED_REPEATS
    )


def last_heard(db: sqlite3.Connection, bssid: str | None) -> float | None:
    """When this AP or one of its clients was last heard, in the order of the capture.

    Not the latest time: the clock of the capturing computer may have been set back.
    """
    row = db.execute(
        "SELECT time_epoch FROM intact_packets WHERE bssid = ? ORDER BY number DESC LIMIT 1",
        (bssid,),
    ).fetchone()
    return row[0] if row else None


def _waited(last: sqlite3.Row, last_heard: float | None) -> bool:
    return last_heard is not None and last_heard - last["time_epoch"] >= ANSWER_TIMEOUT_SECONDS


def _times_sent(rows: Sequence[sqlite3.Row]) -> int:
    """How often the last message was sent. Radio retransmissions count as one.

    Once means it was probably answered: whoever waits for an answer asks again.
    """
    last = rows[-1]
    times = 0
    previous = None
    for row in rows:
        if any(row[column] != last[column] for column in MESSAGE_COLUMNS):
            continue
        if previous is None or (
            row["time_epoch"] - previous["time_epoch"] >= MINIMUM_REPEAT_SECONDS
            and not is_copy(row, previous)
        ):
            times += 1
        previous = row
    return times


def is_copy(row: sqlite3.Row, earlier: sqlite3.Row) -> bool:
    """True when both are the same frame: sent again by the radio, or heard by two adapters.

    A frame keeps its sequence number when it is sent again. Zero is also what
    some tools write when they do not know the number, so it proves nothing.
    """
    return (
        bool(row["seq"])
        and all(row[name] == earlier[name] for name in ("seq", "ta", "subtype"))
        and abs(row["time_epoch"] - earlier["time_epoch"]) < SAME_FRAME_SECONDS
    )
