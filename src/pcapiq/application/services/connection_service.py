"""Follow one Wi-Fi client through each attempt to join a network.

An attempt is the frames from authentication to the next attempt or disconnect.
Each step (authentication, association, 802.1X, key handshake, DHCP, first data)
is timed and judged from the capture index, so the result says which step
failed or was slow and which frames show it.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import sqlite3
from typing import Any, NamedTuple

from pcapiq.application.services.certainty import (
    accepted_silently,
    gave_up,
    is_copy,
    last_heard,
    went_unanswered,
)
from pcapiq.application.services.packet_service import INVOLVES_MAC, normalize_mac
from pcapiq.application.services.wifi_service import (
    AKM_NAMES,
    REASON_CODES,
    SUBTYPE_ASSOC_RESPONSE,
    SUBTYPE_AUTH,
    SUBTYPE_BEACON,
    SUBTYPE_DEAUTH,
    SUBTYPE_DISASSOC,
    SUBTYPE_PROBE_RESPONSE,
    SUBTYPE_REASSOC_RESPONSE,
    describes_security,
    evidence_from,
    int_set,
    is_unicast,
    validate_limit,
)
from pcapiq.application.utils.converters import epoch_to_iso
from pcapiq.schemas.findings import Finding, sort_findings
from pcapiq.schemas.ports import PacketIndexProvider
from pcapiq.schemas.repositories import CaptureRepository

SUBTYPE_ASSOC_REQUEST = 0x00
SUBTYPE_REASSOC_REQUEST = 0x02
REQUESTS = (SUBTYPE_ASSOC_REQUEST, SUBTYPE_REASSOC_REQUEST)
RESPONSES = (SUBTYPE_ASSOC_RESPONSE, SUBTYPE_REASSOC_RESPONSE)
DISCONNECTS = (SUBTYPE_DEAUTH, SUBTYPE_DISASSOC)

AUTH_ALGORITHMS = {
    0: "Open System",
    1: "Shared Key",
    2: "Fast BSS Transition (802.11r)",
    3: "SAE (WPA3)",
    4: "FILS",
    5: "FILS",
    6: "FILS",
}
AUTH_FT, AUTH_SAE, AUTH_SHARED_KEY = 2, 3, 1
# Anti-clogging token required, hash-to-element, and SAE-PK are part of a normal SAE exchange.
SAE_CONTINUE_STATUS = frozenset({76, 126, 127})

STATUS_CODES = {
    1: "unspecified failure",
    10: "capabilities not supported",
    12: "association denied",
    13: "authentication algorithm not supported",
    14: "unexpected authentication sequence number",
    15: "challenge failure",
    16: "authentication timeout",
    17: "AP is full: too many associated stations",
    18: "client does not support the AP's basic rates",
    30: "refused temporarily; try again later",
    34: "poor channel conditions",
    37: "request declined",
    40: "invalid information element",
    41: "invalid group cipher",
    42: "invalid pairwise cipher",
    43: "invalid AKM",
    45: "invalid RSN capabilities",
    46: "cipher rejected by policy",
    53: "invalid PMKID",
    77: "SAE group not supported",
    104: "denied: client lacks HE (Wi-Fi 6) support",
}
EAP_METHODS = {
    13: "EAP-TLS",
    18: "EAP-SIM",
    21: "EAP-TTLS",
    23: "EAP-AKA",
    25: "PEAP",
    43: "EAP-FAST",
    50: "EAP-AKA'",
    52: "EAP-PWD",
    55: "TEAP",
}
EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE = 1, 2, 3, 4
DHCP_NAMES = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform",
}
DHCP_ACK, DHCP_NAK = 5, 6
DHCP_FROM_SERVER = frozenset({2, 5, 6})
PSK_AKMS = frozenset({2, 4, 6, 19, 20})

JOIN_COLUMNS = (
    "number, time_epoch, subtype, ta, ra, bssid, auth_alg, auth_seq, status_code, reason_code, "
    "current_ap, mobility_domain, eap_code, eap_type, eapol_msg, dhcp_type, dhcp_id, protected, seq"
)

# Display filter that selects exactly the frames collected for each step.
STEP_FILTERS = {
    "authentication": "wlan.fc.type_subtype == 0x000b",
    "association": "wlan.fc.type_subtype <= 0x0003",
    "eap": "eap.code",
    "key_handshake": "wlan_rsna_eapol.keydes.msgnr",
    "dhcp": "dhcp.option.dhcp",
}


CLOCK_SET_BACK_SECONDS = 1.0
CLOCK_DIFFERENCE_SECONDS = 0.1


@dataclass
class Attempt:
    bssid: str | None
    frames: dict[str, list[sqlite3.Row]] = field(
        default_factory=lambda: {name: [] for name in STEP_FILTERS}
    )
    disconnect: sqlite3.Row | None = None
    first_data: sqlite3.Row | None = None

    def all_frames(self) -> list[sqlite3.Row]:
        rows = [row for step in self.frames.values() for row in step]
        rows += [row for row in (self.disconnect, self.first_data) if row is not None]
        return _in_time_order(sorted(rows, key=lambda row: row["number"]))

    def last_number(self) -> int:
        return max((row["number"] for step in self.frames.values() for row in step), default=0)


@dataclass
class _Step:
    name: str
    status: str  # ok, inferred, failed, or incomplete
    frames: list[sqlite3.Row]
    completed_by: sqlite3.Row | None
    detail: dict[str, Any]
    problem: str | None = None
    confidence: str = "high"

    def duration_ms(self) -> float | None:
        if not self.frames:
            return None
        end = self.completed_by or self.frames[-1]
        return milliseconds(self.frames[0], end)

    def to_dict(self, origin: float) -> dict[str, Any]:
        first = self.frames[0] if self.frames else None
        last = self.completed_by or (self.frames[-1] if self.frames else None)
        return {
            "step": self.name,
            "status": self.status,
            "offset_ms": round((first["time_epoch"] - origin) * 1000, 1) if first else None,
            "duration_ms": self.duration_ms(),
            "first_frame": first["number"] if first else None,
            "last_frame": last["number"] if last else None,
            **self.detail,
            "problem": self.problem,
        }


class ConnectionService:
    def __init__(
        self,
        repository: CaptureRepository,
        index: PacketIndexProvider,
        thresholds: Mapping[str, float],
    ) -> None:
        self._repository = repository
        self._index = index
        self._thresholds = thresholds

    def diagnose(self, capture_id: str, client_mac: str, limit: int = 20) -> dict[str, Any]:
        validate_limit(limit)
        mac = normalize_mac(client_mac, "client_mac")
        capture = self._repository.get(capture_id)
        slow_ms = self._thresholds["slow_connection_ms"]
        index = self._index.get(capture)
        with index.connect() as db:
            found = db.execute(
                f"SELECT 1 FROM intact_packets WHERE {INVOLVES_MAC} LIMIT 1", (mac,)
            ).fetchone()
            attempts = split_attempts(mac, _connection_rows(db, mac))
            judged = _judge_all(db, mac, attempts, {}, slow_ms)
        outcomes = _count_outcomes(judged)
        results = [result for result, _ in judged[:limit]]
        findings = [finding for _, items in judged[:limit] for finding in items]
        return {
            "capture_id": capture.capture_id,
            "client_mac": mac,
            "found": found is not None,
            "attempt_count": len(attempts),
            "outcomes": outcomes,
            "truncated": len(attempts) > limit,
            "attempts": results,
            "findings": sort_findings(findings, index.damaged_frames),
            "thresholds_used": {"slow_connection_ms": slow_ms},
        }

    def diagnose_all(self, capture_id: str) -> dict[str, Any]:
        """Every client's attempts at once: the findings of ``diagnose``, without the steps."""
        slow_ms = self._thresholds["slow_connection_ms"]
        security: dict[str | None, Security] = {}
        outcomes = Counter[str]()
        findings: list[Finding] = []
        clients: set[str] = set()
        index = self._index.get(self._repository.get(capture_id))
        with index.connect() as db:
            for mac, rows in join_rows_by_client(db, dhcp=True).items():
                judged = _judge_all(db, mac, split_attempts(mac, rows), security, slow_ms)
                if judged:
                    clients.add(mac)
                outcomes.update(_count_outcomes(judged))
                findings.extend(finding for _, items in judged for finding in items)
        return {
            "clients": clients,
            "outcomes": {name: outcomes[name] for name in ("connected", "failed", "incomplete")},
            "findings": sort_findings(findings, index.damaged_frames),
        }


Judged = tuple[dict[str, Any], list[Finding]]


class Security(NamedTuple):
    """What the capture shows about an AP. ``needs_keys`` is None when it does not say."""

    needs_keys: bool | None
    akms: set[int]
    ssid: str | None
    last_heard: float | None


def _judge_all(
    db: sqlite3.Connection,
    mac: str,
    attempts: Sequence[Attempt],
    security: dict[str | None, Security],
    slow_ms: float,
) -> list[Judged]:
    """Judge each attempt. ``security`` remembers what each AP advertises between calls."""
    judged = []
    for number, attempt in enumerate(attempts, start=1):
        following = attempts[number] if number < len(attempts) else None
        attempt.first_data = first_data_frame(db, mac, attempt, following)
        if attempt.bssid not in security:
            security[attempt.bssid] = advertised_security(db, attempt.bssid)
        judged.append(
            judge_attempt(mac, number, attempt, security[attempt.bssid], following is None, slow_ms)
        )
    return judged


def _count_outcomes(judged: Sequence[Judged]) -> dict[str, int]:
    counts = {"connected": 0, "failed": 0, "incomplete": 0}
    for result, _ in judged:
        counts[result["outcome"]] += 1
    return counts


def join_rows_by_client(
    db: sqlite3.Connection, only: str | None = None, *, dhcp: bool = False
) -> dict[str, list[sqlite3.Row]]:
    """Each client's connection frames, read in one pass over the index.

    DHCP answers may be broadcast, so they go to every client that used the
    transaction ID.
    """
    clients: dict[str, list[sqlite3.Row]] = defaultdict(list)
    transactions: dict[int, set[str]] = defaultdict(set)
    if dhcp:
        for row in db.execute(
            "SELECT DISTINCT dhcp_id, ta, sa, bssid FROM intact_packets "
            "WHERE dhcp_id IS NOT NULL AND dhcp_type IS NOT NULL"
        ):
            senders = {row["ta"], row["sa"]} - {row["bssid"]}
            transactions[row["dhcp_id"]] |= {mac for mac in senders if is_unicast(mac)}
    rows = db.execute(
        f"SELECT {JOIN_COLUMNS} FROM intact_packets WHERE subtype IN (0, 1, 2, 3, ?, ?, ?) "
        "OR eap_code IS NOT NULL OR eapol_msg IS NOT NULL "
        f"{'OR dhcp_type IS NOT NULL ' if dhcp else ''}ORDER BY number",
        (SUBTYPE_AUTH, *DISCONNECTS),
    )
    for row in rows:
        if row["dhcp_type"] is not None:
            owners = transactions.get(row["dhcp_id"], set())
        else:
            owner = row["ra"] if row["ta"] == row["bssid"] else row["ta"]
            owners = {owner} if is_unicast(owner) and is_unicast(row["bssid"]) else set()
        for mac in owners:
            if only in (None, mac):
                clients[mac].append(row)
    return clients


def _connection_rows(db: sqlite3.Connection, mac: str) -> list[sqlite3.Row]:
    """Every frame that can move this client's connection forward or end it.

    DHCP answers may be broadcast, so they are matched by transaction ID.
    """
    return db.execute(
        f"SELECT {JOIN_COLUMNS} FROM intact_packets "
        f"WHERE ({INVOLVES_MAC} AND (subtype IN (0, 1, 2, 3, ?, ?, ?) OR eap_code IS NOT NULL "
        "OR eapol_msg IS NOT NULL)) OR (dhcp_type IS NOT NULL AND dhcp_id IN "
        "(SELECT dhcp_id FROM intact_packets WHERE dhcp_id IS NOT NULL AND ? IN (ta, sa))) ORDER BY number",
        (mac, SUBTYPE_AUTH, *DISCONNECTS, mac),
    ).fetchall()


def _step_of(row: sqlite3.Row) -> str | None:
    if row["subtype"] == SUBTYPE_AUTH:
        return "authentication"
    if row["subtype"] in REQUESTS + RESPONSES:
        return "association"
    if row["eap_code"] is not None:
        return "eap"
    if row["eapol_msg"] is not None:
        return "key_handshake"
    return "dhcp" if row["dhcp_type"] is not None else None


def _in_time_order(rows: Sequence[sqlite3.Row]) -> list[sqlite3.Row]:
    """The rows by time. Frames from two adapters may be stored slightly out of order.

    A larger step back means that the clock was set, and then the order of the
    capture is right.
    """
    ordered: list[sqlite3.Row] = []
    part: list[sqlite3.Row] = []
    latest = float("-inf")
    for row in rows:
        if row["time_epoch"] < latest - CLOCK_SET_BACK_SECONDS:
            ordered += sorted(part, key=lambda item: item["time_epoch"])
            part, latest = [], float("-inf")
        part.append(row)
        latest = max(latest, row["time_epoch"])
    return ordered + sorted(part, key=lambda item: item["time_epoch"])


def split_attempts(mac: str, rows: Sequence[sqlite3.Row]) -> list[Attempt]:
    attempts: list[Attempt] = []
    current: Attempt | None = None
    for row in _in_time_order(rows):
        step = _step_of(row)
        if step is None:  # deauthentication or disassociation
            if current is not None and current.bssid in (None, row["bssid"]):
                current.disconnect = row
                current = None
            continue
        if current is None or _starts_attempt(mac, current, step, row):
            current = Attempt(bssid=row["bssid"])
            attempts.append(current)
        current.frames[step].append(row)
    return attempts


def _starts_attempt(mac: str, current: Attempt, step: str, row: sqlite3.Row) -> bool:
    if step not in ("authentication", "association"):
        return False
    if row["bssid"] != current.bssid:
        return True
    if row["ta"] != mac:
        return False  # only the client starts an attempt
    seen = current.frames[step]
    if any(is_copy(row, item) for item in seen):
        return False
    if (
        seen
        and not any(item["ta"] == mac for item in seen)
        and 0 <= row["time_epoch"] - seen[0]["time_epoch"] < CLOCK_DIFFERENCE_SECONDS
    ):
        # The AP has answered a request that was not seen. With two adapters whose clocks
        # differ a little, this is that request, and not another try.
        return False
    later = [
        name for name in ("association", "eap", "key_handshake", "dhcp") if current.frames[name]
    ]
    if step == "authentication":
        refused = any(
            item["ta"] != mac and _auth_refused(item) for item in current.frames["authentication"]
        )
        return bool(later) or refused
    answered = any(item["subtype"] in RESPONSES for item in current.frames["association"])
    return answered or any(name != "association" for name in later)


def advertised_security(db: sqlite3.Connection, bssid: str | None) -> Security:
    """What the AP advertises, and when it was last heard."""
    heard = last_heard(db, bssid)
    rows = db.execute(
        "SELECT len, cap_len, privacy, rsn_akms, wpa_version, ssid FROM intact_packets WHERE bssid = ? AND subtype IN (?, ?)",
        (bssid, SUBTYPE_BEACON, SUBTYPE_PROBE_RESPONSE),
    ).fetchall()
    if not rows:
        return Security(None, set(), None, heard)
    akms = set().union(*(int_set(row["rsn_akms"]) for row in rows))
    keyed: bool | None = bool(akms) or any(row["wpa_version"] for row in rows)
    if not keyed and not any(describes_security(row) for row in rows):
        keyed = None
    ssid = next((row["ssid"] for row in rows if row["ssid"]), None)
    return Security(keyed, akms, ssid, heard)


def first_data_frame(
    db: sqlite3.Connection, mac: str, attempt: Attempt, following: Attempt | None
) -> sqlite3.Row | None:
    """The client's first ordinary data frame after the last connection step."""
    ends = [row["number"] for row in (attempt.disconnect,) if row is not None]
    if following is not None:
        ends.append(following.all_frames()[0]["number"])
    return db.execute(
        "SELECT number, time_epoch, protected, ip_src FROM intact_packets WHERE ta = ? AND bssid IS ? "
        "AND subtype BETWEEN 32 AND 47 AND subtype & 4 = 0 AND eapol_msg IS NULL "
        "AND eap_code IS NULL AND dhcp_type IS NULL AND protocols NOT LIKE '%:eapol%' "
        "AND number > ? AND number < ? ORDER BY number LIMIT 1",
        (mac, attempt.bssid, attempt.last_number(), min(ends, default=1 << 62)),
    ).fetchone()


# --------------------------------------------------------------------- judging steps
def judge_attempt(
    mac: str,
    number: int,
    attempt: Attempt,
    security: Security,
    is_last: bool,
    slow_ms: float,
) -> Judged:
    needs_keys, akms, ssid, heard = security
    steps = [
        judge(mac, attempt.frames[name], akms)
        for name, judge in STEP_JUDGES.items()
        if attempt.frames[name]
    ]
    _accept_what_later_steps_prove(steps, attempt, heard)
    data = attempt.first_data
    fast_transition = any(row["auth_alg"] == AUTH_FT for row in attempt.frames["authentication"])
    done = {step.name for step in steps if step.status in ("ok", "inferred")}
    missing_keys = (
        needs_keys is not False
        and "association" in done
        and not attempt.frames["key_handshake"]
        and not fast_transition
        and not (data is not None and (data["protected"] or needs_keys is None))
    )

    problem = next((step for step in steps if step.status == "failed"), None)
    stalled = next((step for step in steps if step.status == "incomplete"), None)
    ended = attempt.disconnect
    if (
        problem is None
        and stalled is not None
        and (ended is not None or not is_last)
        and gave_up(stalled.frames, ended, by_ap=ended is not None and ended["ta"] != mac)
    ):
        problem = stalled
    if (
        problem is None
        and stalled is not None
        and len(stalled.frames) > 1
        and went_unanswered(stalled.frames, heard)
    ):
        problem = stalled

    if problem is None and stalled is not None:
        # The capture may just have missed the answer, so do not suggest a cause.
        stalled.problem = "the capture does not show how this step ended"

    if problem is not None:
        outcome = "failed"
    elif stalled is not None or (missing_keys and data is None):
        outcome = "incomplete"
    elif data is not None or done & {"key_handshake", "dhcp"} or (fast_transition and done):
        outcome = "connected"
    else:
        outcome = "incomplete"

    frames = attempt.all_frames()
    origin = frames[0]["time_epoch"]
    total_ms = None
    if outcome == "connected":
        ends = [step.completed_by or step.frames[-1] for step in steps] or [frames[0]]
        position = {row["number"]: index for index, row in enumerate(frames)}
        total_ms = milliseconds(frames[0], max(ends, key=lambda row: position[row["number"]]))
    slowest = max(steps, key=lambda step: step.duration_ms() or 0, default=None)
    disconnect = attempt.disconnect
    result = {
        "attempt": number,
        "bssid": attempt.bssid,
        "ssid": ssid,
        "start_time": epoch_to_iso(origin),
        "first_frame": min(row["number"] for row in frames),
        "last_frame": max(row["number"] for row in frames),
        "capture_started_midway": not (
            attempt.frames["authentication"] or attempt.frames["association"]
        ),
        "outcome": outcome,
        "failed_step": problem.name if problem else None,
        "diagnosis": problem.problem
        if problem
        else _describe(outcome, steps, missing_keys, stalled),
        "connect_time_ms": total_ms,
        "slowest_step": slowest.name if slowest and slowest.duration_ms() else None,
        "steps": [step.to_dict(origin) for step in steps],
        "first_data_frame": data["number"] if data is not None else None,
        "disconnect": None
        if disconnect is None
        else {
            "frame": disconnect["number"],
            "sent_by": "client" if disconnect["ta"] == mac else "ap",
            "reason_code": disconnect["reason_code"],
            "reason": REASON_CODES.get(disconnect["reason_code"] or -1),
        },
    }

    findings = []
    target = f"'{ssid}' ({attempt.bssid})" if ssid else str(attempt.bssid)
    if problem is not None:
        findings.append(
            Finding(
                id="CONN-ATTEMPT-FAILED",
                severity="critical",
                category="connectivity",
                subject=mac,
                title=f"Attempt {number} to join {target} failed at {problem.name}: {problem.problem}",
                confidence=problem.confidence,  # type: ignore[arg-type]
                metrics={"attempt": number, "failed_step": problem.name},
                evidence=_step_evidence(mac, problem),
            )
        )
    elif total_ms is not None and total_ms > slow_ms and slowest is not None:
        findings.append(
            Finding(
                id="CONN-SLOW-JOIN",
                severity="warning",
                category="connectivity",
                subject=mac,
                title=(
                    f"Attempt {number} to join {target} took {total_ms / 1000:.1f} s (threshold "
                    f"{slow_ms / 1000:g} s); {slowest.name} took {slowest.duration_ms() / 1000:.1f} s"  # type: ignore[operator]
                ),
                confidence="high",
                metrics={
                    "attempt": number,
                    "connect_time_ms": total_ms,
                    "slowest_step": slowest.name,
                },
                evidence=_step_evidence(mac, slowest),
            )
        )
    return result, findings


def _accept_what_later_steps_prove(
    steps: list[_Step], attempt: Attempt, heard: float | None
) -> None:
    """A later step proves an earlier one finished, even if the capture missed its last frame."""
    order = list(STEP_FILTERS)
    # Encrypted data, or an encrypted goodbye, needs the keys the connection ends with.
    proven_by_data = any(
        row is not None and row["protected"] for row in (attempt.first_data, attempt.disconnect)
    )
    # A client has an address when it sends from one. 169.254 is what it picks without DHCP.
    address = attempt.first_data["ip_src"] if attempt.first_data is not None else None
    has_address = bool(address) and not address.startswith(("0.", "169.254."))
    latest = max((order.index(step.name) for step in steps), default=-1)
    for step in steps:
        if step.status != "incomplete":
            continue
        later = order.index(step.name) < latest
        silent = (
            step.name == "key_handshake"
            and attempt.disconnect is None
            and accepted_silently(step.frames, heard)
        )
        proven = has_address if step.name == "dhcp" else proven_by_data
        if later or silent or proven:
            step.status, step.problem = "inferred", None


def _describe(outcome: str, steps: list[_Step], missing_keys: bool, stalled: _Step | None) -> str:
    if outcome == "connected":
        inferred = [step.name for step in steps if step.status == "inferred"]
        if inferred:
            return (
                "Connected. The capture missed some frames of: "
                f"{', '.join(inferred)}; later frames show it finished."
            )
        return "Connected."
    if stalled is not None:
        return (
            f"Unknown: the capture stops, or misses frames, during {stalled.name}, so it does not "
            "show whether the client got in."
        )
    if missing_keys:
        return "Associated, but no key handshake or encrypted data follows in this capture."
    return "The capture does not show how this attempt ended."


def _step_evidence(mac: str, step: _Step):  # type: ignore[no-untyped-def]
    numbers = [row["number"] for row in step.frames]
    who = f"wlan.addr == {mac}"
    if step.name == "dhcp":
        ids = sorted({row["dhcp_id"] for row in step.frames})
        who = "(" + " || ".join(f"dhcp.id == 0x{value:08x}" for value in ids) + ")"
    return evidence_from(
        f"{STEP_FILTERS[step.name]} && {who} && frame.number >= {min(numbers)} && "
        f"frame.number <= {max(numbers)}",
        sorted(step.frames, key=lambda row: row["number"]),
    )


def _auth_refused(row: sqlite3.Row) -> bool:
    status = row["status_code"] or 0
    return status != 0 and not (row["auth_alg"] == AUTH_SAE and status in SAE_CONTINUE_STATUS)


def _status_text(code: int) -> str:
    return f"status {code}" + (f" ({STATUS_CODES[code]})" if code in STATUS_CODES else "")


def _authentication(mac: str, rows: list[sqlite3.Row], akms: set[int]) -> _Step:
    algorithm = rows[-1]["auth_alg"]
    final_sequence = 4 if algorithm == AUTH_SHARED_KEY else 2
    answers = [row for row in rows if row["ta"] != mac]
    accepted = next(
        (
            row
            for row in answers
            if row["auth_seq"] == final_sequence and not (row["status_code"] or 0)
        ),
        None,
    )
    detail = {"method": AUTH_ALGORITHMS.get(algorithm, f"algorithm {algorithm}")}
    refused = next((row for row in reversed(answers) if _auth_refused(row)), None)
    if accepted is not None:
        return _Step("authentication", "ok", rows, accepted, detail)
    if refused is not None:
        text = f"the AP refused authentication with {_status_text(refused['status_code'])}"
        if algorithm == AUTH_SAE:
            text += "; for WPA3 this is often a wrong password"
        return _Step("authentication", "failed", rows, refused, detail, text)
    if not answers:
        text = f"the AP never answered {len(rows)} authentication request(s) in this capture"
    elif algorithm == AUTH_SAE and any(row["ta"] == mac and row["auth_seq"] == 2 for row in rows):
        text = (
            "the AP did not accept the client's SAE confirm, which usually means a wrong "
            "WPA3 password"
        )
    else:
        text = "the authentication exchange stopped before the AP accepted it"
    return _Step("authentication", "incomplete", rows, None, detail, text, "heuristic")


def _association(mac: str, rows: list[sqlite3.Row], akms: set[int]) -> _Step:
    previous = next((row["current_ap"] for row in rows if row["current_ap"]), None)
    kind = (
        "reassociation"
        if any(
            row["subtype"] in (SUBTYPE_REASSOC_REQUEST, SUBTYPE_REASSOC_RESPONSE) for row in rows
        )
        else "association"
    )
    detail = {"type": kind, "previous_bssid": previous}
    answers = [row for row in rows if row["subtype"] in RESPONSES]
    accepted = next((row for row in answers if row["status_code"] == 0), None)
    if accepted is not None:
        return _Step("association", "ok", rows, accepted, detail)
    if answers and answers[-1]["status_code"]:
        text = f"the AP refused the {kind} with {_status_text(answers[-1]['status_code'])}"
        return _Step("association", "failed", rows, answers[-1], detail, text)
    text = f"the AP never answered the {kind} request in this capture"
    return _Step("association", "incomplete", rows, None, detail, text, "heuristic")


def _eap(mac: str, rows: list[sqlite3.Row], akms: set[int]) -> _Step:
    methods = [row["eap_type"] for row in rows if (row["eap_type"] or 0) > 3]
    method = EAP_METHODS.get(methods[-1], f"EAP type {methods[-1]}") if methods else None
    client_wait = network_wait = 0.0
    for previous, row in zip(rows, rows[1:], strict=False):
        gap = row["time_epoch"] - previous["time_epoch"]
        if previous["eap_code"] == EAP_RESPONSE:
            network_wait += gap
        else:
            client_wait += gap
    detail = {
        "method": method,
        # Time the client waited for the AP and its RADIUS server, and the reverse.
        "waiting_on_network_ms": round(network_wait * 1000, 1),
        "waiting_on_client_ms": round(client_wait * 1000, 1),
    }
    ending = next((row for row in rows if row["eap_code"] in (EAP_SUCCESS, EAP_FAILURE)), None)
    name = method or "802.1X"
    if ending is not None and ending["eap_code"] == EAP_SUCCESS:
        return _Step("eap", "ok", rows, ending, detail)
    if ending is not None:
        text = (
            f"{name} ended in EAP-Failure: the authentication server rejected the client's "
            "identity, password, or certificate, or its policy denied access"
        )
        return _Step("eap", "failed", rows, ending, detail, text)
    silent = (
        "the AP or its RADIUS server stopped answering"
        if rows[-1]["eap_code"] == EAP_RESPONSE
        else "the client stopped answering (a common cause is an untrusted server certificate)"
    )
    return _Step("eap", "incomplete", rows, None, detail, f"{name}: {silent}", "heuristic")


def _key_handshake(mac: str, rows: list[sqlite3.Row], akms: set[int]) -> _Step:
    messages = [row["eapol_msg"] for row in rows]
    detail = {"messages": [f"M{message}" for message in messages[:20]]}
    final = next((row for row in rows if row["eapol_msg"] == 4), None)
    if final is not None:
        return _Step("key_handshake", "ok", rows, final, detail)
    last = max(messages)
    if last == 1:
        text = "the client never answered message 1 of the 4-way handshake"
    elif last == 2:
        text = "the AP did not accept message 2 of the 4-way handshake"
        if akms & PSK_AKMS or not akms:
            text += ", which usually means a wrong passphrase"
        else:
            names = ", ".join(AKM_NAMES.get(akm, str(akm)) for akm in sorted(akms))
            text += f" (key management: {names})"
    else:
        text = "message 4 of the 4-way handshake is missing"
    return _Step("key_handshake", "incomplete", rows, None, detail, text, "heuristic")


def _dhcp(mac: str, rows: list[sqlite3.Row], akms: set[int]) -> _Step:
    types = [row["dhcp_type"] for row in rows]
    detail = {"messages": [DHCP_NAMES.get(value, str(value)) for value in types[:20]]}
    final = next((row for row in rows if row["dhcp_type"] == DHCP_ACK), None)
    if final is not None:
        return _Step("dhcp", "ok", rows, final, detail)
    if types[-1] == DHCP_NAK:
        text = "the DHCP server refused the requested address (NAK)"
        return _Step("dhcp", "failed", rows, rows[-1], detail, text)
    if DHCP_FROM_SERVER.isdisjoint(types):
        text = f"no DHCP server answered {len(rows)} request(s), so the client has no IP address"
    else:
        text = "the DHCP exchange stopped before the client got an address"
    return _Step("dhcp", "incomplete", rows, None, detail, text, "heuristic")


STEP_JUDGES: dict[str, Callable[[str, list[sqlite3.Row], set[int]], _Step]] = {
    "authentication": _authentication,
    "association": _association,
    "eap": _eap,
    "key_handshake": _key_handshake,
    "dhcp": _dhcp,
}


def milliseconds(first: sqlite3.Row, last: sqlite3.Row) -> float:
    return round((last["time_epoch"] - first["time_epoch"]) * 1000, 1)
