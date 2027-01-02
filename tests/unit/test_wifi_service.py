"""WifiService tests against a hand-built index (no TShark needed)."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
import sqlite3
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.index.fields import INDEX_FIELDS
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.thresholds import load_thresholds
from pcapiq.schemas.models import CaptureInfo

AP = "00:11:22:33:44:01"


class FakeIndex:
    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        columns = ", ".join(f"{field.column} {field.sql_type}" for field in INDEX_FIELDS)
        self.db.execute(f"CREATE TABLE packets ({columns})")

    def add(self, **values: object) -> None:
        self.db.execute(
            f"INSERT INTO packets ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})",
            tuple(values.values()),
        )

    def get(self, capture: CaptureInfo) -> "FakeIndex":
        return self

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        yield self.db


def client_mac(number: int) -> str:
    return f"aa:aa:aa:00:{number >> 8:02x}:{number & 255:02x}"


def build(client_count: int) -> tuple[WifiService, FakeIndex]:
    """Clients that send data, fail association, stall at M2, and are deauthenticated."""
    index = FakeIndex()
    for number in range(client_count):
        mac = client_mac(number)
        up = {"ta": mac, "ra": AP, "sa": mac, "da": AP, "bssid": AP}
        down = {"ta": AP, "ra": mac, "sa": AP, "da": mac, "bssid": AP}
        index.add(subtype=0x28, **up)
        index.add(subtype=0x0B, status_code=0, **down)
        index.add(subtype=0x01, status_code=17, **down)
        index.add(subtype=0x28, eapol_msg=1, **down)
        index.add(subtype=0x28, eapol_msg=2, **up)
        index.add(subtype=0x0C, reason_code=15, **down)
    repository = InMemoryCaptureRepository()
    repository.register(CaptureInfo("x", Path("x.pcap"), 1, 0.0, datetime.now(UTC)))
    return WifiService(repository, index, load_thresholds(None)), index


class WifiClientTests(unittest.TestCase):
    def test_events_are_attributed_to_the_right_client(self) -> None:
        service, _ = build(3)
        result = service.clients("x")
        self.assertEqual(result["total_clients"], 3)
        for position, client in enumerate(result["clients"]):
            first = position * 6 + 1
            self.assertEqual(client["rx_frames"], 4)
            self.assertEqual(client["handshake_messages_seen"], [1, 2])
            self.assertEqual([item["frame"] for item in client["disconnects"]], [first + 5])
            frames = {
                finding["id"]: finding["evidence"]["example_frames"]
                for finding in result["findings"]
                if finding["subject"] == client["mac"]
            }
            self.assertEqual(
                frames,
                {
                    "CONN-AUTH-ASSOC-FAILURE": [first + 2],
                    "SEC-HANDSHAKE-INCOMPLETE": [first + 3, first + 4],
                    "CONN-DISCONNECT": [first + 5],
                },
            )

    def test_disconnect_without_a_readable_reason(self) -> None:
        service, index = build(0)
        mac = client_mac(0)
        index.add(subtype=0x28, ta=mac, ra=AP, sa=mac, da=AP, bssid=AP)
        index.add(subtype=0x0C, protected=1, ta=AP, ra=mac, sa=AP, da=mac, bssid=AP)
        titles = [item["title"] for item in service.clients("x")["findings"]]
        self.assertEqual(
            titles,
            [
                f"Client {mac} was disconnected 1 time(s); the reason is encrypted or was not captured"
            ],
        )

    def test_a_few_retries_in_a_short_capture_are_not_a_problem(self) -> None:
        for retries, frames, severity in (
            (3, 20, None),  # 15%, but it may well be 5%
            (300, 2000, "warning"),  # the same rate, and now certain
            (30, 100, "warning"),  # surely above 10%, not surely above 25%
            (300, 1000, "critical"),
        ):
            with self.subTest(retries=retries, frames=frames):
                wifi, index = build(0)
                mac = client_mac(1)
                for number in range(frames):
                    index.add(subtype=0x28, ta=mac, bssid=AP, retry=int(number < retries))
                result = wifi.clients("x")
                client = result["clients"][0]
                self.assertEqual(client["retry_rate"], retries / frames)
                self.assertLess(client["retry_rate_at_least"], client["retry_rate"])
                found = [item["severity"] for item in result["findings"]]
                self.assertEqual(found, [severity] if severity else [])

    def test_query_count_does_not_grow_with_clients(self) -> None:
        counts = []
        for client_count in (2, 200):
            service, index = build(client_count)
            statements: list[str] = []
            index.db.set_trace_callback(statements.append)
            self.assertEqual(service.clients("x", "", 1000)["client_count"], client_count)
            counts.append(len(statements))
        self.assertEqual(counts[0], counts[1])


class NetworkTests(unittest.TestCase):
    def test_fast_roaming_needs_a_matching_key_type(self) -> None:
        for akms, expected in (("2", True), ("1,5", True), ("2,4", False), ("13", False)):
            with self.subTest(akms=akms):
                wifi, index = build(0)
                index.add(subtype=0x08, bssid=AP, ssid="Lab", rsn_akms=akms, mobility_domain=1)
                found = [item["id"] for item in wifi.networks("x")["findings"]]
                self.assertEqual("CFG-FT-WITHOUT-KEY-TYPE" in found, expected)

    def test_fast_roaming_on_an_open_network_needs_no_key_type(self) -> None:
        wifi, index = build(0)
        index.add(subtype=0x08, bssid=AP, ssid="Guest", mobility_domain=1)
        found = [item["id"] for item in wifi.networks("x")["findings"]]
        self.assertEqual(found, ["SEC-OPEN-NETWORK"])


if __name__ == "__main__":
    unittest.main()
