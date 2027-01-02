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
    ARP,
    BOOTP,
    DHCP,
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
    Dot11ReassoReq,
    Dot11ReassoResp,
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

CHANNEL_FREQ = {1: 2412, 6: 2437, 11: 2462, 36: 5180, 40: 5200}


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
        Rate=rate,  # Mbps; Scapy converts to 500 kbps units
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


# --------------------------------------------------------------- connection scenario
AP_SECURE = "00:11:22:33:55:01"  # CorpSecure, 802.1X, channel 36
AP_OPEN = "00:11:22:33:55:02"  # Guest, open, channel 6
AP_SAE = "00:11:22:33:55:03"  # Home3, WPA3-Personal, channel 11
AP_PSK = "00:11:22:33:55:04"  # HomePSK, WPA2-PSK, channel 1
EAP_PEAP = 25
MOBILITY_DOMAIN = Dot11Elt(ID=54, info=struct.pack("<HB", 0x1234, 0))  # 802.11r


def rsn(akm: int) -> Dot11EltRSN:
    return Dot11EltRSN(
        akm_suites=[AKMSuite(suite=akm)],
        mfp_capable=0,
        mfp_required=0,
        group_management_cipher_suite=None,
    )


class Exchange:
    """Frames between one client and one AP, added at explicit times."""

    def __init__(self, timeline: Timeline, client: str, bssid: str, channel: int) -> None:
        self.timeline, self.client, self.bssid, self.channel = timeline, client, bssid, channel

    def management(self, at: float, subtype: int, body: object, *, from_ap: bool) -> None:
        sender, receiver = (self.bssid, self.client) if from_ap else (self.client, self.bssid)
        header = Dot11(type=0, subtype=subtype, addr1=receiver, addr2=sender, addr3=self.bssid)
        self.timeline.add(at, radio(self.channel, -50 if from_ap else -55) / header / body)

    def data(
        self, at: float, ethertype: int, body: object, *, from_ap: bool, broadcast: bool = False
    ) -> None:
        if from_ap:
            header = Dot11(
                type=2,
                subtype=0,
                FCfield="from_DS",
                addr1=BROADCAST if broadcast else self.client,
                addr2=self.bssid,
                addr3=self.bssid,
            )
        else:
            header = Dot11(
                type=2,
                subtype=0,
                FCfield="to_DS",
                addr1=self.bssid,
                addr2=self.client,
                addr3=BROADCAST if broadcast else self.bssid,
            )
        snap = LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0, code=ethertype)
        self.timeline.add(at, radio(self.channel, -50 if from_ap else -55) / header / snap / body)

    def authenticate(self, at: float) -> None:
        self.management(at, 11, Dot11Auth(algo=0, seqnum=1, status=0), from_ap=False)
        self.management(at + 0.002, 11, Dot11Auth(algo=0, seqnum=2, status=0), from_ap=True)

    def associate(self, at: float, ssid: bytes, status: int = 0) -> None:
        request = Dot11AssoReq(cap="ESS", listen_interval=10) / Dot11Elt(ID="SSID", info=ssid)
        self.management(at, 0, request, from_ap=False)
        answer = Dot11AssoResp(cap="ESS", status=status, AID=1)
        self.management(at + 0.003, 1, answer, from_ap=True)

    def eap(self, at: float, code: int, kind: int | None, *, from_ap: bool) -> None:
        body = b"" if kind is None else bytes([kind, 0])
        packet = struct.pack("!BBH", code, 1, 4 + len(body)) + body
        header = struct.pack("!BBH", 2, 0, len(packet))
        self.data(at, 0x888E, Raw(header + packet), from_ap=from_ap)

    def peap(self, at: float, network_delay: float, result: int) -> float:
        """Identity plus three PEAP rounds, then EAP-Success (3) or EAP-Failure (4)."""
        self.eap(at, 1, 1, from_ap=True)
        at += 0.005
        self.eap(at, 2, 1, from_ap=False)
        for _ in range(3):
            at += network_delay
            self.eap(at, 1, EAP_PEAP, from_ap=True)
            at += 0.005
            self.eap(at, 2, EAP_PEAP, from_ap=False)
        at += 0.005
        self.eap(at, result, None, from_ap=True)
        return at

    def handshake(self, at: float, messages: tuple[int, ...] = (1, 2, 3, 4)) -> None:
        for index, message in enumerate(messages):
            self.timeline.add(
                at + index * 0.002,
                eapol_frame(self.channel, -52, self.bssid, self.client, message, 1),
            )

    def dhcp(self, at: float, kind: str, transaction: int) -> None:
        from_server = kind in ("offer", "ack", "nak")
        packet = (
            IP(
                src="192.168.1.1" if from_server else "0.0.0.0",  # noqa: S104 - DHCP source
                dst="255.255.255.255",
            )
            / UDP(sport=67 if from_server else 68, dport=68 if from_server else 67)
            / BOOTP(op=2 if from_server else 1, xid=transaction)
            / DHCP(options=[("message-type", kind), "end"])
        )
        self.data(at, 0x0800, packet, from_ap=from_server, broadcast=True)

    def sae(self, at: float, sequence: int, *, from_ap: bool, status: int = 0) -> None:
        body = struct.pack("<H", 19) + bytes(96) if sequence == 1 else bytes(34)
        frame = Dot11Auth(algo=3, seqnum=sequence, status=status) / Raw(body)
        self.management(at, 11, frame, from_ap=from_ap)

    def reassociate(self, at: float, ssid: bytes, old: str, status: int = 0) -> None:
        request = (
            Dot11ReassoReq(cap="ESS", listen_interval=10, current_AP=old)
            / Dot11Elt(ID="SSID", info=ssid)
            / MOBILITY_DOMAIN
        )
        self.management(at, 2, request, from_ap=False)
        answer = Dot11ReassoResp(cap="ESS", status=status, AID=1)
        self.management(at + 0.003, 3, answer, from_ap=True)

    def fast_transition(self, at: float, ssid: bytes, old: str) -> None:
        """802.11r over the air: two authentication frames, then a reassociation. 23 ms."""
        self.management(at, 11, Dot11Auth(algo=2, seqnum=1, status=0), from_ap=False)
        self.management(at + 0.01, 11, Dot11Auth(algo=2, seqnum=2, status=0), from_ap=True)
        self.reassociate(at + 0.02, ssid, old)

    def encrypted_traffic(self, at: float, *, retry: bool = False) -> None:
        header = Dot11(
            type=2,
            subtype=0,
            FCfield="to_DS+protected" + ("+retry" if retry else ""),
            addr1=self.bssid,
            addr2=self.client,
            addr3=self.bssid,
        )
        self.timeline.add(at, radio(self.channel, -55) / header / Raw(b"x" * 100))

    def traffic(self, at: float) -> None:
        body = (
            IP(src="192.168.1.50", dst="192.168.1.1") / UDP(sport=5000, dport=5001) / Raw(b"x" * 64)
        )
        self.data(at, 0x0800, body, from_ap=False)

    def deauth(self, at: float, reason: int) -> None:
        self.management(at, 12, Dot11Deauth(reason=reason), from_ap=True)


def connection_client(number: int) -> str:
    return f"ba:ba:ba:00:00:{number:02x}"


def connections_scenario() -> list[object]:
    """One client per way a connection can succeed or fail."""
    timeline = Timeline()
    networks = (
        (AP_SECURE, b"CorpSecure", 36, 1),
        (AP_OPEN, b"Guest", 6, None),
        (AP_SAE, b"Home3", 11, 8),
        (AP_PSK, b"HomePSK", 1, 2),
    )
    for bssid, ssid, channel, akm in networks:
        for index in range(10):
            frame = beacon(bssid, ssid, channel, -50, privacy=akm is not None, rsn=False)
            if akm is not None:
                frame = frame / rsn(akm)
            timeline.add(index * 0.9 + channel * 0.0001, frame)

    # 1: joins over 802.1X, but each RADIUS round trip takes 900 ms.
    client = Exchange(timeline, connection_client(1), AP_SECURE, 36)
    client.authenticate(0.1)
    client.associate(0.11, b"CorpSecure")
    client.handshake(client.peap(0.12, 0.9, 3) + 0.002)

    # 2: RADIUS rejects the client.
    client = Exchange(timeline, connection_client(2), AP_SECURE, 36)
    client.authenticate(0.2)
    client.associate(0.21, b"CorpSecure")
    client.deauth(client.peap(0.22, 0.01, 4) + 0.002, 23)

    # 3: the AP is full (association status 17).
    client = Exchange(timeline, connection_client(3), AP_PSK, 1)
    client.authenticate(0.3)
    client.associate(0.31, b"HomePSK", status=17)

    # 4: wrong WPA3 password: the AP never accepts the client's confirm.
    client = Exchange(timeline, connection_client(4), AP_SAE, 11)
    client.sae(0.4, 1, from_ap=False)
    client.sae(0.41, 1, from_ap=True)
    for retry in range(3):
        client.sae(0.42 + retry * 0.5, 2, from_ap=False)

    # 5: open network, but no DHCP server answers.
    client = Exchange(timeline, connection_client(5), AP_OPEN, 6)
    client.authenticate(0.5)
    client.associate(0.51, b"Guest")
    for retry in range(3):
        client.dhcp(0.6 + retry * 2.0, "discover", 0x5005)

    # 6: open network with a full DHCP exchange (broadcast answers), then traffic.
    client = Exchange(timeline, connection_client(6), AP_OPEN, 6)
    client.authenticate(0.7)
    client.associate(0.71, b"Guest")
    for index, kind in enumerate(("discover", "offer", "request", "ack")):
        client.dhcp(0.8 + index * 0.01, kind, 0x6006)
    client.traffic(0.9)

    # 7: the AP never answers.
    client = Exchange(timeline, connection_client(7), AP_PSK, 1)
    for retry in range(3):
        body = Dot11Auth(algo=0, seqnum=1, status=0)
        client.management(1.0 + retry * 0.2, 11, body, from_ap=False)

    # 8: wrong passphrase, disconnected with reason 15, then the right one.
    client = Exchange(timeline, connection_client(8), AP_PSK, 1)
    client.authenticate(1.1)
    client.associate(1.11, b"HomePSK")
    client.handshake(1.12, (1, 2, 1, 2))
    client.deauth(1.2, 15)
    client.authenticate(3.1)
    client.associate(3.11, b"HomePSK")
    client.handshake(3.12)

    return timeline.sorted_frames()


# ------------------------------------------------------------------ airtime scenario
CLIENT_FAST = "ca:ca:ca:00:00:01"
CLIENT_WIFI6 = "ca:ca:ca:00:00:03"
CLIENT_SLOW = "ca:ca:ca:00:00:02"


def cck(signal: int, rate: float) -> RadioTap:
    """Radio header for an 802.11b (CCK) frame on channel 6."""
    return RadioTap(
        present="Flags+Rate+Channel+dBm_AntSignal",
        Flags=0,
        Rate=rate,  # Mbps; Scapy converts to 500 kbps units
        ChannelFrequency=CHANNEL_FREQ[6],
        ChannelFlags=0x00A0,  # 2.4 GHz, CCK
        dBm_AntSignal=signal,
    )


def wifi6(signal: int) -> RadioTap:
    """Radiotap header of a Wi-Fi 6 frame: 20 MHz, one stream, MCS 9, 114.7 Mbps."""
    return RadioTap(
        present="Flags+Channel+dBm_AntSignal+HE",
        Flags=0,
        ChannelFrequency=5180,
        ChannelFlags="5GHz+OFDM",
        dBm_AntSignal=signal,
        he_data1=0x4020,  # single user; MCS and bandwidth are known
        he_data2=0x0002,  # guard interval is known
        he_data3=9 << 8,
        he_data5=0,  # 20 MHz, 0.8 us guard interval
        he_data6=1,  # one spatial stream
    )


def airtime_scenario() -> list[object]:
    """Three seconds of a crowded channel 6 and a quiet channel 36."""
    timeline = Timeline()
    bssids = [f"00:11:22:33:66:{number:02x}" for number in range(1, 15)]
    for index in range(30):
        for number, bssid in enumerate(bssids):
            frame = beacon(bssid, f"Net{number + 1:02d}".encode(), 6, -55, privacy=True, rsn=True)
            timeline.add(index * 0.1 + number * 0.002, cck(-55, 1.0) / frame.payload)
        quiet = beacon("00:11:22:33:66:f0", b"Quiet", 36, -50, privacy=True, rsn=True)
        timeline.add(index * 0.1 + 0.0005, quiet)

    payload = Raw(b"x" * 1400)
    for client, count, rate, retry_every in (
        (CLIENT_FAST, 200, 54.0, 0),
        (CLIENT_SLOW, 100, 1.0, 3),
    ):
        for index in range(count):
            retry = bool(retry_every) and index % retry_every == 0
            header = Dot11(
                type=2,
                subtype=8,
                FCfield="to_DS+protected" + ("+retry" if retry else ""),
                addr1=bssids[0],
                addr2=client,
                addr3=bssids[0],
                SC=index << 4,
            )
            head = radio(6, -50, rate) if rate > 11 else cck(-75, rate)
            timeline.add(0.03 + index * 2.9 / count, head / header / payload)
    for index in range(100):
        header = Dot11(
            type=2,
            subtype=8,
            FCfield="to_DS+protected",
            addr1="00:11:22:33:66:f0",
            addr2=CLIENT_WIFI6,
            addr3="00:11:22:33:66:f0",
            SC=index << 4,
        )
        timeline.add(0.031 + index * 0.029, wifi6(-50) / header / payload)
    return timeline.sorted_frames()


# ------------------------------------------------------------------ roaming scenario
CAMPUS = ("00:11:22:33:77:01", "00:11:22:33:77:02")  # Campus, 802.1X + 802.11r, 36 and 40
CAMPUS_UNHEARD = "00:11:22:33:77:03"  # never sends a captured frame
OTHER_NETWORK = "00:11:22:33:77:f0"  # Visitors, channel 40


def roaming_scenario() -> list[object]:
    """One client per kind of roam, and two that change AP without roaming."""
    timeline = Timeline()
    for bssid, ssid, channel in (
        (CAMPUS[0], b"Campus", 36),
        (CAMPUS[1], b"Campus", 40),
        (OTHER_NETWORK, b"Visitors", 40),
    ):
        for index in range(20):
            frame = beacon(bssid, ssid, channel, -50, privacy=True, rsn=False) / rsn(1)
            if ssid == b"Campus":
                frame = frame / MOBILITY_DOMAIN
            timeline.add(index * 2.0 + channel * 0.0001 + (ssid != b"Campus") * 0.001, frame)

    def link(number: int, bssid: str) -> Exchange:
        channel = 36 if bssid == CAMPUS[0] else 40
        return Exchange(timeline, f"da:da:da:00:00:{number:02x}", bssid, channel)

    # 1: an 802.11r roam. Last data 10 ms before it, first data 27 ms after its end.
    link(1, CAMPUS[0]).encrypted_traffic(0.99)
    link(1, CAMPUS[1]).fast_transition(1.0, b"Campus", CAMPUS[0])
    link(1, CAMPUS[1]).encrypted_traffic(1.05)

    # 2: the same roam with a full 802.1X login; each RADIUS round trip takes 200 ms.
    link(2, CAMPUS[0]).encrypted_traffic(1.95)
    roam = link(2, CAMPUS[1])
    roam.authenticate(2.0)
    roam.reassociate(2.01, b"Campus", CAMPUS[0])
    roam.handshake(roam.peap(2.02, 0.2, 3) + 0.002)
    roam.encrypted_traffic(3.0)

    # 3: the new AP is full (status 17).
    link(3, CAMPUS[0]).encrypted_traffic(3.0)
    link(3, CAMPUS[1]).authenticate(3.1)
    link(3, CAMPUS[1]).reassociate(3.11, b"Campus", CAMPUS[0], status=17)
    link(3, CAMPUS[0]).encrypted_traffic(3.2)

    # 4: bounces between the two APs: three roams that undo the one before.
    link(4, CAMPUS[0]).encrypted_traffic(4.0)
    for index in range(4):
        old, new = CAMPUS[index % 2], CAMPUS[(index + 1) % 2]
        link(4, new).fast_transition(5.0 + index * 3, b"Campus", old)
        link(4, new).encrypted_traffic(5.1 + index * 3)

    # 5: the capture missed the handshake; only the data shows the roam.
    link(5, CAMPUS[0]).encrypted_traffic(6.0)
    link(5, CAMPUS[1]).encrypted_traffic(6.5)

    # 6: arrives from an AP this capture never heard.
    link(6, CAMPUS[0]).fast_transition(7.0, b"Campus", CAMPUS_UNHEARD)

    # 7: joins a different network, which is not a roam.
    link(7, CAMPUS[0]).encrypted_traffic(8.0)
    link(7, OTHER_NETWORK).authenticate(8.1)
    link(7, OTHER_NETWORK).associate(8.11, b"Visitors")
    link(7, OTHER_NETWORK).handshake(8.12)

    # 8: comes back 31 seconds later, which is a new connection, not a roam.
    link(8, CAMPUS[0]).encrypted_traffic(1.0)
    link(8, CAMPUS[1]).authenticate(32.0)
    link(8, CAMPUS[1]).associate(32.01, b"Campus")
    link(8, CAMPUS[1]).handshake(32.02)
    link(8, CAMPUS[1]).encrypted_traffic(32.1)
    return timeline.sorted_frames()


# ----------------------------------------------------------------- security scenario
def security_scenario() -> list[object]:
    """A deauthentication attack, a rogue AP, and the harmless cases next to them."""
    timeline = Timeline()
    personal = rsn(2)
    transition = Dot11EltRSN(
        akm_suites=[AKMSuite(suite=2), AKMSuite(suite=8)],
        mfp_capable=1,
        mfp_required=0,
        group_management_cipher_suite=None,
    )
    for number, ssid, channel, security in (
        (1, b"Office", 36, personal),
        (2, b"Office", 36, personal),
        (3, b"Office", 6, None),  # the rogue copy has no encryption
        (4, b"Home", 11, transition),
        (5, b"Home", 11, personal),
        (6, b"Cafe", 1, transition),
    ):
        for index in range(20):
            frame = beacon(
                f"00:11:22:33:88:{number:02x}",
                ssid,
                channel,
                -62,
                privacy=security is not None,
                rsn=False,
            )
            if security is not None:
                frame = frame / security
            timeline.add(index * 0.2 + number * 0.001, frame)

    def deauthenticate(at: float, number: int, channel: int, signal: int) -> None:
        bssid = f"00:11:22:33:88:{number:02x}"
        header = Dot11(type=0, subtype=12, addr1=BROADCAST, addr2=bssid, addr3=bssid)
        timeline.add(at, radio(channel, signal) / header / Dot11Deauth(reason=7))

    for index in range(40):  # 40 in two seconds, 32 dB stronger than the AP
        deauthenticate(1.0 + index * 0.05, 1, 36, -30)
    for index in range(15):  # 15 in under a second, at the AP's own signal
        deauthenticate(1.0 + index * 0.05, 6, 1, -62)
    for index in range(5):  # an AP removing a few clients
        deauthenticate(1.0 + index * 0.1, 5, 11, -62)
    return timeline.sorted_frames()


# ------------------------------------------------------------------ healthy scenario
HEALTHY_PSK = "00:11:22:33:99:01"  # HomePSK, channel 36
HEALTHY_SECURE = "00:11:22:33:99:02"  # CorpSecure, 802.1X, channel 40


def healthy_scenario() -> list[object]:
    """Nothing is wrong, but the capture is short: it misses frames, the beginning, and the end."""
    timeline = Timeline()
    for bssid, ssid, channel, akm in (
        (HEALTHY_PSK, b"HomePSK", 36, 2),
        (HEALTHY_SECURE, b"CorpSecure", 40, 1),
    ):
        for index in range(25):
            frame = beacon(bssid, ssid, channel, -50, privacy=True, rsn=False) / rsn(akm)
            timeline.add(index * 0.4 + channel * 0.0001, frame)

    def client(number: int, bssid: str = HEALTHY_PSK) -> Exchange:
        channel = 36 if bssid == HEALTHY_PSK else 40
        return Exchange(timeline, f"ea:ea:ea:00:00:{number:02x}", bssid, channel)

    def join(link: Exchange, at: float, messages: tuple[int, ...]) -> None:
        link.authenticate(at)
        link.associate(at + 0.01, b"HomePSK")
        link.handshake(at + 0.02, messages)

    # 1: a short visit in which 3 of 20 data frames happen to be retries.
    join(client(1), 0.2, (1, 2, 3, 4))
    for index in range(20):
        client(1).encrypted_traffic(0.3 + index * 0.01, retry=index in (4, 5, 13))

    # 2: was connected before the capture began.
    for index in range(10):
        client(2).encrypted_traffic(0.05 + index * 0.5)

    # 3: the capture missed message 4, but the encrypted data shows the keys work.
    join(client(3), 1.0, (1, 2, 3))
    client(3).encrypted_traffic(1.1)

    # 4: the same without data. The AP never repeats message 3, so message 4 reached it.
    join(client(4), 2.0, (1, 2, 3))

    # 5: a full 802.1X login.
    link = client(5, HEALTHY_SECURE)
    link.authenticate(3.0)
    link.associate(3.01, b"CorpSecure")
    link.handshake(link.peap(3.02, 0.02, 3) + 0.002)
    link.encrypted_traffic(3.3)

    # 6 and 7: the capture ends while they join.
    join(client(6), 9.95, (1, 2))
    link = client(7, HEALTHY_SECURE)
    link.authenticate(9.9)
    link.associate(9.91, b"CorpSecure")
    link.eap(9.92, 1, 1, from_ap=True)
    link.eap(9.925, 2, 1, from_ap=False)
    link.eap(9.945, 1, EAP_PEAP, from_ap=True)
    return timeline.sorted_frames()


# ----------------------------------------------------------------- address scenario
AP_SHOP = "00:11:22:33:aa:01"  # Shop, open, channel 6


def addresses_scenario() -> list[object]:
    """Two clients with one IP address, and addresses that change hands for good reasons."""
    timeline = Timeline()
    for index in range(10):
        timeline.add(index * 0.5, beacon(AP_SHOP, b"Shop", 6, -50, privacy=False, rsn=False))

    def claim(at: float, mac: str, address: str) -> None:
        body = ARP(op=1, hwsrc=mac, psrc=address, hwdst="00:00:00:00:00:00", pdst="10.0.0.1")
        Exchange(timeline, mac, AP_SHOP, 6).data(at, 0x0806, body, from_ap=False, broadcast=True)

    def client(number: int) -> str:
        return f"fa:fa:fa:00:00:{number:02x}"

    for index in range(3):  # 1 and 2 are both configured with 10.0.0.5
        claim(0.1 + index, client(1), "10.0.0.5")
        claim(0.6 + index, client(2), "10.0.0.5")
    for index in range(2):  # 3 leaves, and DHCP gives its address to 4
        claim(0.2 + index * 0.2, client(3), "10.0.0.6")
        claim(2.2 + index * 0.2, client(4), "10.0.0.6")
    for index in range(2):  # 5 and 6 ask whether an address is free
        claim(0.3 + index, client(5), "0.0.0.0")  # noqa: S104 - ARP probe
        claim(0.7 + index, client(6), "0.0.0.0")  # noqa: S104 - ARP probe
    for index in range(2):  # two routers share one address (VRRP)
        claim(0.4 + index, "00:00:5e:00:01:01", "10.0.0.1")
        claim(0.8 + index, client(7), "10.0.0.1")
    return timeline.sorted_frames()


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    scenarios = {
        "wifi_office.pcap": office_scenario,
        "wifi_connections.pcap": connections_scenario,
        "wifi_airtime.pcap": airtime_scenario,
        "wifi_roaming.pcap": roaming_scenario,
        "wifi_security.pcap": security_scenario,
        "wifi_healthy.pcap": healthy_scenario,
        "wifi_addresses.pcap": addresses_scenario,
    }
    for name, scenario in scenarios.items():
        destination = OUTPUT / name
        wrpcap(str(destination), scenario(), linktype=127)  # LINKTYPE_IEEE802_11_RADIOTAP
        print(f"wrote {destination}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
