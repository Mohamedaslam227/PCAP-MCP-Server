"""Wireshark command-line executable discovery."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

from pcapiq.schemas.errors import DependencyNotFoundError


def _default_locations() -> list[str]:
    if os.name == "nt":
        roots = {
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
        }
        return [str(Path(root) / "Wireshark" / "tshark.exe") for root in roots if root]
    if sys.platform == "darwin":
        return [
            "/Applications/Wireshark.app/Contents/MacOS/tshark",
            "/opt/homebrew/bin/tshark",
            "/usr/local/bin/tshark",
        ]
    return ["/usr/bin/tshark", "/usr/local/bin/tshark"]


def find_tshark(configured_path: str | None = None) -> str:
    candidates = [
        configured_path,
        os.environ.get("TSHARK_PATH"),
        shutil.which("tshark"),
        *_default_locations(),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate).resolve())

    raise DependencyNotFoundError(
        "TShark was not found. Install Wireshark (https://www.wireshark.org/download.html) "
        "including TShark, add it to PATH, or set TSHARK_PATH."
    )


def find_capinfos(tshark_path: str) -> str:
    tshark = Path(tshark_path)
    executable_name = "capinfos.exe" if tshark.suffix.lower() == ".exe" else "capinfos"
    adjacent = tshark.with_name(executable_name)
    if adjacent.is_file():
        return str(adjacent)

    discovered = shutil.which(executable_name)
    if discovered:
        return str(Path(discovered).resolve())

    raise DependencyNotFoundError(
        "Capinfos was not found. Install Wireshark command-line tools or add "
        "their directory to PATH."
    )


def creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)
