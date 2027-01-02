"""The right answer for every capture the benchmark uses.

Synthetic captures come from ``scripts/make_wifi_fixtures.py``, so their problems
are known by construction. The answers for Wireshark's own test captures were
read from the frames with TShark, not from PcapIQ.
"""

# Problems each synthetic capture contains: (finding ID, what it is about).
# Anything else reported as a warning or critical problem counts as a false alarm.
SYNTHETIC: dict[str, set[tuple[str, str]]] = {
    "wifi_connections.pcap": {
        ("CONN-SLOW-JOIN", "ba:ba:ba:00:00:01"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:02"),
        ("CONN-DISCONNECT", "ba:ba:ba:00:00:02"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:03"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:04"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:05"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:07"),
        ("CONN-ATTEMPT-FAILED", "ba:ba:ba:00:00:08"),
        ("CONN-DISCONNECT", "ba:ba:ba:00:00:08"),
        ("SEC-OPEN-NETWORK", "00:11:22:33:55:02"),
    },
    "wifi_airtime.pcap": {
        ("AIR-HIGH-UTILIZATION", "channel 6"),
        ("AIR-BEACON-OVERHEAD", "channel 6"),
        ("AIR-RETRY-OVERHEAD", "channel 6"),
        ("AIR-SLOW-CLIENT", "ca:ca:ca:00:00:02"),
        ("MAC-HIGH-RETRY", "ca:ca:ca:00:00:02"),
        ("RF-LOW-CLIENT-SIGNAL", "ca:ca:ca:00:00:02"),
    },
    "wifi_roaming.pcap": {
        ("ROAM-SLOW", "da:da:da:00:00:02"),
        ("CONN-ATTEMPT-FAILED", "da:da:da:00:00:03"),
        ("ROAM-PING-PONG", "da:da:da:00:00:04"),
    },
    "wifi_security.pcap": {
        ("SEC-DEAUTH-FLOOD", "00:11:22:33:88:01"),
        ("SEC-DEAUTH-FLOOD", "00:11:22:33:88:06"),
        ("SEC-MIXED-SECURITY", "Office"),
        ("SEC-OPEN-NETWORK", "00:11:22:33:88:03"),
    },
    "wifi_addresses.pcap": {
        ("NET-DUPLICATE-IP", "10.0.0.5"),
        ("SEC-OPEN-NETWORK", "00:11:22:33:aa:01"),
    },
    # Healthy, but short and incomplete: nothing may be reported.
    "wifi_healthy.pcap": set(),
    "wifi_office.pcap": {
        ("SEC-WEP", "00:11:22:33:44:04"),
        ("SEC-UNENCRYPTED-DATA", "00:11:22:33:44:01"),
        ("SEC-OPEN-NETWORK", "00:11:22:33:44:02"),
        ("CONN-ATTEMPT-FAILED", "aa:aa:aa:00:00:03"),
        ("CONN-DISCONNECT", "aa:aa:aa:00:00:03"),
        ("CONN-DISCONNECT", "aa:aa:aa:00:00:02"),
        ("MAC-HIGH-RETRY", "aa:aa:aa:00:00:02"),
        ("RF-LOW-CLIENT-SIGNAL", "aa:aa:aa:00:00:02"),
    },
}

# Wireshark's test captures at a fixed version, downloaded when the benchmark runs.
PUBLIC_SOURCE = "https://gitlab.com/wireshark/wireshark/-/raw/v4.6.0/test/captures/"


def _public(
    sha256: str, security: str | None, protection: str | None, connections: int, roams: int = 0
) -> dict[str, object]:
    return {
        "sha256": sha256,
        "security": security,
        "management_frame_protection": protection,
        "successful_connections": connections,
        "roams": roams,
    }


# Every connection in these captures succeeds, so no failure may be reported.
PUBLIC: dict[str, dict[str, object]] = {
    "owe.pcapng.gz": _public(
        "39cf8b7d3744d3f7bf43a3c395458401743779a19c1276d95364fec58cfa4309",
        "OWE (Enhanced Open)",
        "required",
        1,
    ),
    "wpa-Induction.pcap.gz": _public(
        "20e02e5dd941b6bd1e1f26955ed4a243b537612f1a5e845d8babed4ef9961eb0",
        "WPA2-Personal (PSK)",
        "none",
        1,
    ),
    # Starts after the beacons, so the network's settings are unknown.
    "wpa-eap-tls.pcap.gz": _public(
        "aa4d9111a53773f9044a5441c7f0c4cbabc181692343404f846ec1aef857b7c9", None, None, 1
    ),
    "wpa1-gtk-rekey.pcapng.gz": _public(
        "61c41322fe9540a36938b0e7cc4c1a60a029144d5d801372be11b3a0f914fff0", "WPA (legacy)", None, 1
    ),
    "wpa2-ft-eap.pcapng.gz": _public(
        "59010950ee2fba1bd04ed751bef1d6ba66efe34fe3e3cada4513aeece511162f",
        "WPA2/WPA3-Enterprise (802.1X)",
        "none",
        1,
    ),
    "wpa2-ft-psk.pcapng.gz": _public(
        "3b2965d9f475e66a388e5c447704b154bdf772a6a40b9d3991704444497284e9",
        "WPA2-Personal (PSK)",
        "none",
        2,
        roams=1,
    ),
    "wpa2-psk-mfp.pcapng.gz": _public(
        "b7ca74623cb80a2495751824c5540226f18449541fc115570879bf60096b0b0b",
        "WPA2-Personal (PSK)",
        "required",
        1,
    ),
    "wpa3-sae.pcapng.gz": _public(
        "1fad55e31da189f6e813ec7ff00c1b6e6b89fa93b45a8dc87b7fa919fe07e29a",
        "WPA3-Personal (SAE)",
        "none",
        1,
    ),
    "wpa3-suiteb-192.pcapng.gz": _public(
        "73b0f902d2447da5a877771be9fd11fa100bbe1ff8b6b1b11ebc6bf937fb0467",
        "WPA3-Enterprise 192-bit",
        "required",
        3,
    ),
    "wpa_ptk_extended_key_id.pcap.gz": _public(
        "26c18f2c09fb1840bc83e74c0b1836abe509110c7c763ee3b573e6c35d56690d",
        "WPA2-Personal (PSK)",
        "none",
        1,
    ),
}
