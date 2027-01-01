"""Generate small, deterministic 802.11 test captures with known answers.

Development-only script; requires Scapy (``pip install -e .[dev]``). Run from
the repository root:

    python scripts/make_wifi_fixtures.py

The expected results for every scenario are documented in
``tests/fixtures/wifi/README.md`` and asserted by the integration tests, so
change both together.
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys

from scapy.all import (  # type: ignore[import-untyped]
    IP,
    LLC,
    SNAP,
    UDP,
    AKMSuite,
    Dot11,
    Dot11AssoReq,
    Dot11AssoResp,
    Dot11Auth,
    Dot11Beacon,
    Dot11Deauth,
    Dot11Elt,
    Dot11EltDSSSet,
    Dot11EltRates,
    Dot11EltRSN,
    Dot11ProbeReq,
    Dot11ProbeResp,
    RadioTap,
    Raw,
    wrpcap,
)

OUTPUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "wifi"
BASE_TIME = 1_734_500_000.0
BROADCAST = "ff:ff:ff:ff:ff:ff"

AP_CORP = "00:11:22:33:44:01"  # CorpNet, WPA2-PSK, channel 36
AP_GUEST = "00:11:22:33:44:02"  # GuestOpen, open, channel 6
AP_HIDDEN = "00:11:22:33:44:03"  # hidden SSID, WPA2-PSK, channel 11
AP_WEP = "00:11:22:33:44:04"  # LegacyWEP, WEP, channel 1

CLIENT_GOOD = "aa:aa:aa:00:00:01"
CLIENT_WEAK = "aa:aa:aa:00:00:02"
CLIENT_BADPSK = "aa:aa:aa:00:00:03"

CHANNEL_FREQ = {1: 2412, 6: 2437, 11: 2462, 36: 5180}


class Timeline:
    def __init__(self) -> None:
        self.frames: list[object] = []

    def add(self, offset: float, frame: object) -> None:
        frame.time = BASE_TIME + offset  # type: ignore[attr-defined]
        self.frames.append(frame)

    def sorted_frames(self) -> list[object]:
        return sorted(self.frames, key=lambda frame: frame.time)  # type: ignore[attr-defined]


def radio(channel: int, signal: int, rate: float = 24.0) -> RadioTap:
    frequency = CHANNEL_FREQ[channel]
    flags = 0x0100 if frequency > 3000 else 0x0080  # 5 GHz / 2.4 GHz
    flags |= 0x0040  # OFDM
    return RadioTap(
        present="Flags+Rate+Channel+dBm_AntSignal",
        Flags=0,
        Rate=int(rate * 2),
        ChannelFrequency=frequency,
        ChannelFlags=flags,
        dBm_AntSignal=signal,
    )


def rsn_psk(*, mfp_capable: bool = False) -> Dot11EltRSN:
    return Dot11EltRSN(
        akm_suites=[AKMSuite(suite=2)],  # PSK
        mfp_capable=int(mfp_capable),
        mfp_required=0,
        group_management_cipher_suite=None,
    )


def beacon(
    bssid: str,
    ssid: bytes,
    channel: int,
    signal: int,
    *,
    privacy: bool,
    rsn: bool,
    enterprise_features: bool = False,
) -> object:
    capability = "ESS+privacy" if privacy else "ESS"
    frame = (
        radio(channel, signal, 6.0)
        / Dot11(type=0, subtype=8, addr1=BROADCAST, addr2=bssid, addr3=bssid)
        / Dot11Beacon(beacon_interval=100, cap=capability)
        / Dot11Elt(ID="SSID", info=ssid)
        / Dot11EltRates(rates=[0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C])
        / Dot11EltDSSSet(channel=channel)
    )
    if enterprise_features:
        # BSS Load: 7 stations, channel utilization 128/255 (50.2%), no admission capacity.
        frame = frame / Dot11Elt(ID=11, info=struct.pack("<HBH", 7, 128, 0))
    if rsn:
        frame = frame / rsn_psk(mfp_capable=enterprise_features)
    if enterprise_features:
        # Mobility Domain (802.11r): identifier 0x1234, over-the-air FT.
        frame = frame / Dot11Elt(ID=54, info=struct.pack("<HB", 0x1234, 0))
    return frame


def eapol_key(key_info: int, replay: int, *, nonce: int, mic: bool, data: bytes) -> bytes:
    key_length = 0 if key_info == 0x030A else 16
    descriptor = struct.pack(
        "!BHHQ32s16s8s8s16sH",
        2,  # RSN key descriptor
        key_info,
        key_length,
        replay,
        bytes([nonce]) * 32 if nonce else bytes(32),
        bytes(16),
        bytes(8),
        bytes(8),
        bytes([0x5A]) * 16 if mic else bytes(16),
        len(data),
    )
    body = descriptor + data
    return struct.pack("!BBH", 2, 3, len(body)) + body


def eapol_frame(
    channel: int, signal: int, bssid: str, client: str, message: int, replay: int
) -> object:
    from_ap = message in (1, 3)
    key_info = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}[message]
    data = {
        1: b"",
        2: bytes(rsn_psk()),
        3: bytes(range(56)),
        4: b"",
    }[message]
    payload = eapol_key(
        key_info,
        replay,
        nonce=0 if message == 4 else 0x10 + message,
        mic=message != 1,
        data=data,
    )
    if from_ap:
        header = Dot11(type=2, subtype=0, FCfield="from_DS", addr1=client, addr2=bssid, addr3=bssid)
    else:
        header = Dot11(type=2, subtype=0, FCfield="to_DS", addr1=bssid, addr2=client, addr3=bssid)
    return (
        radio(channel, signal)
        / header
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0, code=0x888E)
        / Raw(payload)
    )


def data_frame(
    channel: int, signal: int, bssid: str, client: str, *, uplink: bool, retry: bool, seq: int
) -> object:
    flags = ("to_DS" if uplink else "from_DS") + ("+retry" if retry else "")
    if uplink:
        header = Dot11(
            type=2, subtype=0, FCfield=flags, addr1=bssid, addr2=client, addr3=bssid, SC=seq << 4
        )
    else:
        header = Dot11(
            type=2, subtype=0, FCfield=flags, addr1=client, addr2=bssid, addr3=bssid, SC=seq << 4
        )
    packet = IP(
        src="10.0.0.10" if uplink else "10.0.0.1", dst="10.0.0.1" if uplink else "10.0.0.10"
    )
    return (
        radio(channel, signal, 54.0)
        / header
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0, code=0x0800)
        / packet
        / UDP(sport=5000, dport=5001)
        / Raw(b"x" * 200)
    )


def join(
    timeline: Timeline,
    start: float,
    client: str,
    bssid: str,
    ssid: bytes,
    channel: int,
    client_signal: int,
    ap_signal: int,
) -> None:
    timeline.add(
        start + 0.000,
        radio(channel, client_signal)
        / Dot11(type=0, subtype=4, addr1=BROADCAST, addr2=client, addr3=BROADCAST)
        / Dot11ProbeReq()
        / Dot11Elt(ID="SSID", info=b""),
    )
    timeline.add(
        start + 0.002,
        radio(channel, ap_signal)
        / Dot11(type=0, subtype=5, addr1=client, addr2=bssid, addr3=bssid)
        / Dot11ProbeResp(beacon_interval=100, cap="ESS+privacy")
        / Dot11Elt(ID="SSID", info=ssid)
        / Dot11EltDSSSet(channel=channel)
        / rsn_psk(),
    )
    timeline.add(
        start + 0.010,
        radio(channel, client_signal)
        / Dot11(type=0, subtype=11, addr1=bssid, addr2=client, addr3=bssid)
        / Dot11Auth(algo=0, seqnum=1, status=0),
    )
    timeline.add(
        start + 0.012,
        radio(channel, ap_signal)
        / Dot11(type=0, subtype=11, addr1=client, addr2=bssid, addr3=bssid)
        / Dot11Auth(algo=0, seqnum=2, status=0),
    )
    timeline.add(
        start + 0.020,
        radio(channel, client_signal)
        / Dot11(type=0, subtype=0, addr1=bssid, addr2=client, addr3=bssid)
        / Dot11AssoReq(cap="ESS+privacy", listen_interval=10)
        / Dot11Elt(ID="SSID", info=ssid)
        / rsn_psk(),
    )
    timeline.add(
        start + 0.023,
        radio(channel, ap_signal)
        / Dot11(type=0, subtype=1, addr1=client, addr2=bssid, addr3=bssid)
        / Dot11AssoResp(cap="ESS+privacy", status=0, AID=1)
        / Dot11EltRates(rates=[0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C]),
    )


def office_scenario() -> list[object]:
    timeline = Timeline()

    # Beacons: about 20 per AP over 2 seconds.
    for index in range(20):
        offset = index * 0.1024
        timeline.add(
            offset + 0.001,
            beacon(AP_CORP, b"CorpNet", 36, -50, privacy=True, rsn=True, enterprise_features=True),
        )
        timeline.add(
            offset + 0.003, beacon(AP_GUEST, b"GuestOpen", 6, -65, privacy=False, rsn=False)
        )
        timeline.add(offset + 0.005, beacon(AP_HIDDEN, b"", 11, -72, privacy=True, rsn=True))
        timeline.add(offset + 0.007, beacon(AP_WEP, b"LegacyWEP", 1, -83, privacy=True, rsn=False))

    # Healthy client: full join, 4-way handshake, 100 uplink + 50 downlink data frames, 2% retries.
    join(timeline, 0.050, CLIENT_GOOD, AP_CORP, b"CorpNet", 36, -52, -50)
    for message in (1, 2, 3, 4):
        timeline.add(
            0.080 + message * 0.002,
            eapol_frame(
                36,
                -52 if message % 2 == 0 else -50,
                AP_CORP,
                CLIENT_GOOD,
                message,
                1 if message < 3 else 2,
            ),
        )
    for index in range(100):
        timeline.add(
            0.200 + index * 0.01,
            data_frame(
                36, -52, AP_CORP, CLIENT_GOOD, uplink=True, retry=index % 50 == 0, seq=index
            ),
        )
    for index in range(50):
        timeline.add(
            0.205 + index * 0.02,
            data_frame(36, -50, AP_CORP, CLIENT_GOOD, uplink=False, retry=False, seq=index),
        )

    # Weak client: -78 dBm, 30% retries, then deauthenticated by the AP (reason 4, inactivity).
    join(timeline, 0.100, CLIENT_WEAK, AP_CORP, b"CorpNet", 36, -78, -50)
    for message in (1, 2, 3, 4):
        timeline.add(
            0.130 + message * 0.002,
            eapol_frame(
                36,
                -78 if message % 2 == 0 else -50,
                AP_CORP,
                CLIENT_WEAK,
                message,
                1 if message < 3 else 2,
            ),
        )
    for index in range(100):
        timeline.add(
            0.300 + index * 0.012,
            data_frame(36, -78, AP_CORP, CLIENT_WEAK, uplink=True, retry=index % 10 < 3, seq=index),
        )
    timeline.add(
        1.800,
        radio(36, -50)
        / Dot11(type=0, subtype=12, addr1=CLIENT_WEAK, addr2=AP_CORP, addr3=AP_CORP)
        / Dot11Deauth(reason=4),
    )

    # Wrong-password client: M1/M2 twice, no M3, deauth reason 15 (4-way handshake timeout).
    join(timeline, 0.400, CLIENT_BADPSK, AP_CORP, b"CorpNet", 36, -60, -50)
    timeline.add(0.430, eapol_frame(36, -50, AP_CORP, CLIENT_BADPSK, 1, 1))
    timeline.add(0.432, eapol_frame(36, -60, AP_CORP, CLIENT_BADPSK, 2, 1))
    timeline.add(1.430, eapol_frame(36, -50, AP_CORP, CLIENT_BADPSK, 1, 2))
    timeline.add(1.432, eapol_frame(36, -60, AP_CORP, CLIENT_BADPSK, 2, 2))
    timeline.add(
        2.430,
        radio(36, -50)
        / Dot11(type=0, subtype=12, addr1=CLIENT_BADPSK, addr2=AP_CORP, addr3=AP_CORP)
        / Dot11Deauth(reason=15),
    )

    return timeline.sorted_frames()


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    destination = OUTPUT / "wifi_office.pcap"
    wrpcap(str(destination), office_scenario(), linktype=127)  # LINKTYPE_IEEE802_11_RADIOTAP
    print(f"wrote {destination}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
