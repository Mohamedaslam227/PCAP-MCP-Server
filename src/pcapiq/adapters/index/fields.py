"""Fields extracted into the capture index and how each is normalized.

Add a field here (and bump ``INDEX_VERSION`` in ``store.py``) to make it
available to every analyzer. Fields the installed TShark does not know are
skipped and stored as NULL, so older Wireshark versions still work.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import dataclass
import re

_MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})+$")


def _first(raw: str) -> str:
    return raw.split(",", 1)[0].strip()


def to_int(raw: str) -> int | None:
    value = _first(raw)
    if not value:
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(float(value))
    except ValueError:
        return None


def to_float(raw: str) -> float | None:
    value = _first(raw)
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def to_bool(raw: str) -> int | None:
    value = _first(raw).lower()
    if value in ("true", "1"):
        return 1
    if value in ("false", "0"):
        return 0
    return None


def to_text(raw: str) -> str | None:
    value = raw.strip()
    return value or None


def to_raw(raw: str) -> str | None:
    """Text kept exactly as TShark printed it."""
    return raw or None


def to_mac(raw: str) -> str | None:
    value = _first(raw).lower().replace("-", ":")
    return value if _MAC.fullmatch(value) else None


def to_int_list(raw: str) -> str | None:
    """Comma-joined integers, e.g. every AKM suite advertised in an RSN element."""
    values = []
    for part in raw.split(","):
        number = to_int(part)
        if number is not None and number not in values:
            values.append(number)
    return ",".join(str(number) for number in values) or None


def to_ssid(raw: str) -> str | None:
    """Decode TShark's SSID output.

    TShark 4.x prints ``wlan.ssid`` as hex bytes and a zero-length SSID as
    ``<MISSING>``. Returns None when no SSID element exists and "" for an
    empty or all-zero (hidden) SSID.
    """
    value = _first(raw)
    if not value:
        return None
    if value == "<MISSING>":
        return ""
    if _HEX.fullmatch(value):
        data = bytes.fromhex(value)
        if not data.strip(b"\x00"):
            return ""
        return data.decode("utf-8", errors="replace")
    return value


@dataclass(frozen=True, slots=True)
class IndexField:
    tshark_field: str
    column: str
    sql_type: str
    convert: Callable[[str], object]
    # Older TShark versions name some fields differently; tried in order.
    fallbacks: tuple[str, ...] = ()

    def resolve(self, available: Collection[str]) -> str | None:
        """Return the name the installed TShark knows this field by, if any."""
        for name in (self.tshark_field, *self.fallbacks):
            if name in available:
                return name
        return None


INDEX_FIELDS: tuple[IndexField, ...] = (
    IndexField("frame.number", "number", "INTEGER PRIMARY KEY", to_int),
    IndexField("frame.time_epoch", "time_epoch", "REAL", to_float),
    IndexField("frame.len", "len", "INTEGER", to_int),
    IndexField("frame.cap_len", "cap_len", "INTEGER", to_int),
    IndexField("frame.protocols", "protocols", "TEXT", to_text),
    # Radio. radiotap.length is the capture's own header, which was never on air.
    IndexField("radiotap.length", "radio_header_len", "INTEGER", to_int),
    # The radio says the checksum was wrong: any part of the frame may be garbled.
    IndexField("radiotap.flags.badfcs", "damaged", "INTEGER", to_bool),
    IndexField("wlan_radio.channel", "channel", "INTEGER", to_int),
    IndexField("wlan_radio.frequency", "frequency", "INTEGER", to_int),
    IndexField("wlan_radio.signal_dbm", "signal_dbm", "INTEGER", to_int),
    IndexField("wlan_radio.noise_dbm", "noise_dbm", "INTEGER", to_int),
    IndexField("wlan_radio.data_rate", "data_rate", "REAL", to_float),
    IndexField("wlan_radio.phy", "phy", "INTEGER", to_int),
    IndexField("wlan_radio.duration", "duration_us", "INTEGER", to_int),
    IndexField("wlan_radio.11n.mcs_index", "mcs_ht", "INTEGER", to_int),
    IndexField("wlan_radio.11ac.mcs", "mcs_vht", "INTEGER", to_int),
    # wlan_radio.11ax.mcs exists from TShark 4.6; the radiotap field is older.
    IndexField(
        "wlan_radio.11ax.mcs",
        "mcs_he",
        "INTEGER",
        to_int,
        fallbacks=("radiotap.he.data_3.data_mcs",),
    ),
    # 802.11 MAC
    IndexField("wlan.fc.type_subtype", "subtype", "INTEGER", to_int),
    IndexField("wlan.fc.retry", "retry", "INTEGER", to_bool),
    IndexField("wlan.fc.pwrmgt", "pwrmgt", "INTEGER", to_bool),
    IndexField("wlan.fc.protected", "protected", "INTEGER", to_bool),
    IndexField("wlan.ta", "ta", "TEXT", to_mac),
    IndexField("wlan.ra", "ra", "TEXT", to_mac),
    IndexField("wlan.sa", "sa", "TEXT", to_mac),
    IndexField("wlan.da", "da", "TEXT", to_mac),
    IndexField("wlan.bssid", "bssid", "TEXT", to_mac),
    IndexField("wlan.seq", "seq", "INTEGER", to_int),
    # Management
    IndexField("wlan.ssid", "ssid", "TEXT", to_ssid),
    IndexField("wlan.ds.current_channel", "ds_channel", "INTEGER", to_int),
    IndexField("wlan.fixed.beacon", "beacon_interval", "INTEGER", to_int),
    IndexField("wlan.fixed.capabilities.privacy", "privacy", "INTEGER", to_bool),
    IndexField("wlan.fixed.status_code", "status_code", "INTEGER", to_int),
    IndexField("wlan.fixed.reason_code", "reason_code", "INTEGER", to_int),
    IndexField("wlan.fixed.auth.alg", "auth_alg", "INTEGER", to_int),
    IndexField("wlan.fixed.auth_seq", "auth_seq", "INTEGER", to_int),
    IndexField("wlan.rsn.akms.type", "rsn_akms", "TEXT", to_int_list),
    IndexField("wlan.rsn.pcs.type", "rsn_pairwise", "TEXT", to_int_list),
    # Says that the WPA element is there. TShark 4.4 leaves its AKM type empty.
    IndexField("wlan.wfa.ie.wpa.version", "wpa_version", "INTEGER", to_int),
    IndexField("wlan.rsn.capabilities.mfpc", "mfp_capable", "INTEGER", to_bool),
    IndexField("wlan.rsn.capabilities.mfpr", "mfp_required", "INTEGER", to_bool),
    IndexField("wlan.mobility_domain.mdid", "mobility_domain", "INTEGER", to_int),
    IndexField("wlan.fixed.current_ap", "current_ap", "TEXT", to_mac),
    # BSS Load element: what the AP itself reports
    IndexField("wlan.qbss.scount", "bss_station_count", "INTEGER", to_int),
    IndexField("wlan.qbss.cu", "bss_channel_utilization", "INTEGER", to_int),  # 0-255
    # Authentication
    IndexField("eap.code", "eap_code", "INTEGER", to_int),
    IndexField("eap.type", "eap_type", "INTEGER", to_int),
    IndexField("wlan_rsna_eapol.keydes.msgnr", "eapol_msg", "INTEGER", to_int),
    # Network
    IndexField("ip.src", "ip_src", "TEXT", to_text),
    IndexField("ip.dst", "ip_dst", "TEXT", to_text),
    IndexField("ipv6.src", "ipv6_src", "TEXT", to_text),
    IndexField("ipv6.dst", "ipv6_dst", "TEXT", to_text),
    IndexField("tcp.stream", "tcp_stream", "INTEGER", to_int),
    IndexField("udp.stream", "udp_stream", "INTEGER", to_int),
    IndexField("dns.id", "dns_id", "INTEGER", to_int),
    IndexField("dns.flags.response", "dns_response", "INTEGER", to_bool),
    IndexField("dns.flags.rcode", "dns_rcode", "INTEGER", to_int),
    IndexField("dhcp.id", "dhcp_id", "INTEGER", to_int),
    IndexField("dhcp.option.dhcp", "dhcp_type", "INTEGER", to_int),
    IndexField("arp.opcode", "arp_opcode", "INTEGER", to_int),
    IndexField("arp.src.hw_mac", "arp_src_mac", "TEXT", to_mac),
    IndexField("arp.src.proto_ipv4", "arp_src_ip", "TEXT", to_text),
    # Wireshark's Info column. Keep this last: it is free text, and the last
    # column of a row may safely contain the separator.
    IndexField("_ws.col.info", "info", "TEXT", to_raw, fallbacks=("_ws.col.Info",)),
)

# Columns packet lookups match on. The index keeps one value per packet, so the
# build records which of these held several different values in some packet.
LOOKUP_COLUMNS = frozenset(
    {
        *("ta", "ra", "sa", "da", "bssid"),
        *("ip_src", "ip_dst", "ipv6_src", "ipv6_dst"),
        *("tcp_stream", "udp_stream", "dns_id", "dhcp_id"),
    }
)

INDEX_COLUMNS = tuple(field.column for field in INDEX_FIELDS)
