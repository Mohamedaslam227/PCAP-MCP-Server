"""Pure parsers and conversion helpers for Wireshark output."""

from collections.abc import Iterable
import re
from typing import Any


def parse_capinfos(output: str) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    interfaces: list[dict[str, Any]] = []
    current_interface: dict[str, Any] | None = None
    interface_pattern = re.compile(r"^Interface #(\d+) info:$")

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue

        match = interface_pattern.match(stripped)
        if match:
            current_interface = {"id": int(match.group(1))}
            interfaces.append(current_interface)
            continue
        if ":" not in stripped:
            continue

        key, value = stripped.split(":", 1)
        normalized_key = key.strip().lower().replace(" ", "_").replace("-", "_")
        if current_interface is not None and raw_line[:1].isspace():
            current_interface[normalized_key] = value.strip()
        else:
            current_interface = None
            metadata[normalized_key] = value.strip()

    metadata["interfaces"] = interfaces
    return metadata


def parse_field_list(lines: Iterable[str]) -> frozenset[str]:
    """Parse ``tshark -G fields`` output into the set of field abbreviations."""
    names: set[str] = set()
    for line in lines:
        if line.startswith("F\t"):
            parts = line.split("\t", 3)
            if len(parts) > 2:
                names.add(parts[2])
    return frozenset(names)


def flatten_json_layer(node: Any) -> dict[str, Any]:
    """Flatten one ``tshark -T json`` layer into ``{field_name: value}``.

    Nested ``*_tree`` objects and tagged-parameter lists are walked so every
    leaf field keeps its real Wireshark name (usable in display filters).
    Repeated fields become lists.
    """
    fields: dict[str, Any] = {}

    def add(key: str, value: Any) -> None:
        if key not in fields:
            fields[key] = value
            return
        existing = fields[key]
        if isinstance(existing, list):
            existing.extend(value if isinstance(value, list) else [value])
        else:
            fields[key] = [existing, *(value if isinstance(value, list) else [value])]

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if isinstance(child, dict):
                    visit(child)
                elif isinstance(child, list):
                    if all(not isinstance(item, (dict, list)) for item in child):
                        add(key, list(child))
                    else:
                        for item in child:
                            visit(item if isinstance(item, (dict, list)) else {key: item})
                else:
                    add(key, child)
        elif isinstance(value, list):
            for item in value:
                visit(item)

    if isinstance(node, (dict, list)):
        visit(node)
    else:
        fields["value"] = node
    return fields
