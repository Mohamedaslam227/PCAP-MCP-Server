"""Two devices using one IPv4 address, seen from the ARP messages they send.

An address that moves to another device once was probably given out again by
DHCP. Only when the first device claims it again afterwards are both using it.
"""

from __future__ import annotations

from collections import defaultdict
import sqlite3

from pcapiq.schemas.findings import MAX_EXAMPLE_FRAMES, Evidence, Finding

# Routers that share an address on purpose also send from it with their own MAC (VRRP, HSRP, GLBP).
SHARED_ROUTER_PREFIXES = (
    "00:00:5e:00:01:",
    "00:00:5e:00:02:",
    "00:00:0c:07:ac:",
    "00:00:0c:9f:f",
    "00:07:b4:00:",
)
MAX_NAMED_DEVICES = 5


def address_conflicts(db: sqlite3.Connection, only: set[str] | None = None) -> list[Finding]:
    """One finding per address. ``only`` keeps those that involve one of these devices."""
    claims: dict[str, list[tuple[int, str]]] = defaultdict(list)
    # A device that checks whether an address is free sends 0.0.0.0, which claims nothing.
    for number, mac, address in db.execute(
        "SELECT number, arp_src_mac, arp_src_ip FROM intact_packets WHERE arp_src_ip IS NOT NULL "
        "AND arp_src_mac IS NOT NULL AND arp_src_ip != '0.0.0.0' ORDER BY number"
    ):
        claims[address].append((number, mac))

    findings = []
    for address, items in claims.items():
        devices = sorted({mac for _, mac in items})
        if (
            not _taken_back([mac for _, mac in items])
            or any(mac.startswith(SHARED_ROUTER_PREFIXES) for mac in devices)
            or (only is not None and only.isdisjoint(devices))
        ):
            continue
        named = ", ".join(devices[:MAX_NAMED_DEVICES])
        findings.append(
            Finding(
                id="NET-DUPLICATE-IP",
                severity="warning",
                category="addressing",
                subject=address,
                title=(
                    f"{len(devices)} devices use the address {address} in turn: {named}. Either "
                    "both have it configured, and their connections will drop, or one answers in "
                    "the other's name (ARP spoofing, or a proxy)"
                ),
                confidence="heuristic",
                metrics={"devices": devices, "claims": len(items)},
                evidence=Evidence(
                    display_filter=f"arp.src.proto_ipv4 == {address}",
                    frame_count=len(items),
                    example_frames=tuple(number for number, _ in items[:MAX_EXAMPLE_FRAMES]),
                ),
            )
        )
    return findings


def _taken_back(owners: list[str]) -> bool:
    """True when a device claims the address again after another one did."""
    seen: set[str] = set()
    previous = None
    for owner in owners:
        if owner != previous and owner in seen:
            return True
        seen.add(owner)
        previous = owner
    return False
