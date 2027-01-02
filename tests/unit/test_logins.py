"""Logins whose real ending is known, judged from a capture that saw all or part of them.

Each story lists the frames the capture saw and how long it heard the AP after
the last one. A failure must be named with its cause. A login that worked, or
whose ending was missed, must not be called a failure.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.models import CaptureInfo
from tests.unit.fake_index import FakeIndex

AP, CLIENT, EVERYONE = "00:11:22:33:44:01", "aa:aa:aa:00:00:01", "ff:ff:ff:ff:ff:ff"
AKM = {"PSK": "2", "EAP": "1", "SAE": "8", "Open": None}
Frame = tuple[float, bool, dict[str, Any]]  # when, sent by the AP, what


def auth(at: float, by_ap: bool, seq: int, status: int = 0, alg: int = 0) -> Frame:
    return at, by_ap, {"subtype": 11, "auth_alg": alg, "auth_seq": seq, "status_code": status}


def request(at: float) -> Frame:
    return at, False, {"subtype": 0}


def response(at: float, status: int = 0) -> Frame:
    return at, True, {"subtype": 1, "status_code": status}


def keys(at: float, *numbers: int) -> list[Frame]:
    """4-way handshake messages, 10 ms apart. The AP sends 1 and 3."""
    return [
        (at + 0.01 * i, n % 2 == 1, {"subtype": 40, "eapol_msg": n, "protocols": "wlan:eapol"})
        for i, n in enumerate(numbers)
    ]


def eap(at: float, code: int, kind: int | None = None) -> Frame:
    values = {"subtype": 40, "eap_code": code, "eap_type": kind, "protocols": "wlan:eapol:eap"}
    return at, code != 2, values


def dhcp(at: float, kind: int) -> Frame:
    by_ap = kind in (2, 5, 6)
    address = "10.0.0.1" if by_ap else "0.0.0.0"
    return at, by_ap, {"subtype": 40, "dhcp_type": kind, "dhcp_id": 7, "ip_src": address}


def goodbye(at: float, by_ap: bool, reason: int) -> Frame:
    return at, by_ap, {"subtype": 12, "reason_code": reason}


def data(at: float, by_ap: bool = False, *, ip: str | None = None) -> Frame:
    return at, by_ap, {"subtype": 40, "protected": int(ip is None), "ip_src": ip}


JOIN = [auth(0, False, 1), auth(0.002, True, 2), request(0.01), response(0.012)]
IDENTITY = [*JOIN, eap(0.1, 1, 1), eap(0.11, 2, 1)]
COMMIT = [auth(0, False, 1, alg=3), auth(0.01, True, 1, alg=3), auth(0.02, False, 2, alg=3)]
DISCOVER = [*JOIN, *(dhcp(at, 1) for at in (0.1, 2, 6))]

# What happened, security, frames, seconds the AP is still heard, part of the diagnosis.
FAILED: list[tuple[str, str, list[Frame], float, str]] = [
    (
        "wrong passphrase, the AP starts over and removes the client",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), *keys(1.1, 1, 2), *keys(2.1, 1, 2), goodbye(3.1, True, 15)],
        20,
        "passphrase",
    ),
    (
        "wrong passphrase, one try, reason 15",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), goodbye(1.1, True, 15)],
        20,
        "passphrase",
    ),
    (
        "wrong passphrase, removed at once with a vague reason",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), goodbye(0.2, True, 1)],
        20,
        "passphrase",
    ),
    (
        "wrong passphrase, the client gives up",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), *keys(1.1, 1, 2), goodbye(1.5, False, 3)],
        20,
        "passphrase",
    ),
    (
        "wrong passphrase, the capture ends after three rounds",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), *keys(1.1, 1, 2), *keys(2.1, 1, 2)],
        0,
        "passphrase",
    ),
    (
        "message 4 never reaches the AP",
        "PSK",
        [
            *JOIN,
            *keys(0.1, 1, 2, 3),
            *(frame for at in (1, 2, 3) for frame in keys(at, 3)),
            goodbye(4, True, 15),
        ],
        20,
        "message 4",
    ),
    ("wrong WPA3 password", "SAE", [*COMMIT, auth(0.03, True, 2, 15, 3)], 20, "WPA3"),
    ("the AP ignores the client", "PSK", [auth(t, False, 1) for t in (0, 0.2, 0.4)], 20, "never"),
    ("the AP is full", "PSK", [*JOIN[:3], response(0.012, 17)], 0, "full"),
    (
        "RADIUS rejects the client",
        "EAP",
        [*IDENTITY, eap(0.2, 1, 25), eap(0.21, 2, 25), eap(0.3, 4)],
        0,
        "rejected",
    ),
    (
        "the client rejects the certificate",
        "EAP",
        [*IDENTITY, eap(0.2, 1, 25), eap(0.21, 2, 25), eap(0.3, 1, 25), goodbye(0.4, False, 3)],
        0,
        "certificate",
    ),
    ("the RADIUS server is down", "EAP", IDENTITY, 60, "RADIUS"),
    ("no DHCP server", "Open", DISCOVER, 20, "no DHCP server"),
    (
        "no DHCP server, the client invents an address",
        "Open",
        [*DISCOVER, data(9, ip="169.254.3.4")],
        20,
        "no DHCP server",
    ),
]

# What happened, security, frames, seconds the AP is still heard, expected outcome.
NOT_FAILED: list[tuple[str, str, list[Frame], float, str]] = [
    ("all seen", "PSK", [*JOIN, *keys(0.1, 1, 2, 3, 4), data(0.2)], 10, "connected"),
    (
        "message 4 missed, the client leaves later",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2, 3), goodbye(60, False, 3)],
        60,
        "incomplete",
    ),
    (
        "messages 3 and 4 missed, removed later for being idle",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), goodbye(300, True, 4)],
        300,
        "incomplete",
    ),
    (
        "message 4 missed, removed soon for being idle",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2, 3), goodbye(2, True, 4)],
        20,
        "incomplete",
    ),
    (
        "messages 3 and 4 missed, data follows",
        "PSK",
        [*JOIN, *keys(0.1, 1, 2), data(1)],
        20,
        "connected",
    ),
    (
        "only the AP heard",
        "PSK",
        [JOIN[1], JOIN[3], *keys(0.1, 1), *keys(0.12, 3), data(0.3, True)],
        20,
        "connected",
    ),
    (
        "only the client heard",
        "PSK",
        [JOIN[0], JOIN[2], *keys(0.1, 2), *keys(0.13, 4), data(0.3)],
        20,
        "connected",
    ),
    (
        "DHCP answer missed, the client uses its address",
        "Open",
        [*JOIN, dhcp(0.1, 1), dhcp(0.11, 2), dhcp(0.12, 3), data(0.3, ip="10.0.0.9")],
        20,
        "connected",
    ),
    (
        "no DHCP answer heard, but the client has an address",
        "Open",
        [JOIN[0], JOIN[2], dhcp(0.1, 1), dhcp(0.12, 3), data(0.3, ip="10.0.0.9")],
        20,
        "connected",
    ),
    (
        "two adapters, the client's clock 30 ms ahead",
        "EAP",
        [
            *((at + 0.03 * (not by_ap), by_ap, values) for at, by_ap, values in IDENTITY),
            eap(0.15, 1, 25),
            eap(0.19, 2, 25),
            eap(0.2, 3),
            *keys(0.3, 1, 2, 3, 4),
        ],
        20,
        "connected",
    ),
    (
        "two adapters hear every frame, 30 ms apart",
        "EAP",
        [
            (at + delay, by_ap, values | {"seq": number})
            for delay in (0, 0.03)
            for number, (at, by_ap, values) in enumerate(
                [*IDENTITY, eap(0.15, 3), *keys(0.16, 1, 2, 3, 4)], start=1
            )
        ],
        20,
        "connected",
    ),
    ("the capture ends after message 2", "PSK", [*JOIN, *keys(0.1, 1, 2)], 0.5, "incomplete"),
    ("the capture ends during 802.1X", "EAP", IDENTITY, 0.5, "incomplete"),
    ("the capture ends during WPA3", "SAE", COMMIT, 0.5, "incomplete"),
    ("one frame of a login", "PSK", JOIN[:1], 20, "incomplete"),
]


def diagnose(security: str, frames: list[Frame], stay: float) -> tuple[dict, list[dict]]:
    beacon = {"subtype": 8, "ssid": "Net", "privacy": int(security != "Open")}
    end = max(at for at, _, _ in frames) + stay
    beacons = [(end * i / 50, None, beacon | {"rsn_akms": AKM[security]}) for i in range(51)]
    index = FakeIndex()
    for number, (at, by_ap, values) in enumerate(
        sorted([*beacons, *frames], key=lambda frame: frame[0]), start=1
    ):
        sender = CLIENT if by_ap is False else AP
        receiver = {None: EVERYONE, True: CLIENT, False: AP}[by_ap]
        common = {"ta": sender, "ra": receiver, "sa": sender, "da": receiver, "bssid": AP}
        common |= {"number": number, "time_epoch": 1e9 + at, "protected": 0, "retry": 0}
        index.add(**(common | {"protocols": "wlan:data"} | values))
    repository = InMemoryCaptureRepository()
    repository.register(CaptureInfo("x", Path("x.pcap"), 1, 0.0, datetime.now(UTC)))
    parts = (repository, index, load_thresholds(None))
    result = ConnectionService(*parts).diagnose("x", CLIENT)  # type: ignore[arg-type]
    clients = WifiService(*parts).clients("x")  # type: ignore[arg-type]
    return result["attempts"][0], [*result["findings"], *clients["findings"]]


class LoginTests(unittest.TestCase):
    def test_failures_are_found_and_explained(self) -> None:
        for name, security, frames, stay, cause in FAILED:
            with self.subTest(name):
                attempt, findings = diagnose(security, frames, stay)
                self.assertEqual(attempt["outcome"], "failed", attempt["diagnosis"])
                self.assertIn(cause, attempt["diagnosis"])
                self.assertIn("CONN-ATTEMPT-FAILED", {item["id"] for item in findings})

    def test_logins_that_did_not_fail_raise_no_alarm(self) -> None:
        for name, security, frames, stay, outcome in NOT_FAILED:
            with self.subTest(name):
                attempt, findings = diagnose(security, frames, stay)
                self.assertEqual(attempt["outcome"], outcome, attempt["diagnosis"])
                # That an AP removed an idle client is true, and not a failed login.
                alarms = [item["title"] for item in findings if item["id"] != "CONN-DISCONNECT"]
                self.assertEqual(alarms, [])
                self.assertNotIn("passphrase", str(attempt))


if __name__ == "__main__":
    unittest.main()
