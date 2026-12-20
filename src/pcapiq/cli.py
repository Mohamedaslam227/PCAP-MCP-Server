"""Command-line entry point: ``pcapiq [serve|doctor|clean] [--toolsets ...]``."""

from __future__ import annotations

import argparse
import logging
import os
import platform
import sys
import tempfile

from pcapiq import __version__
from pcapiq.schemas.errors import ApplicationError, ConfigurationError


def _list_toolsets() -> str:
    from pcapiq.api.tools import DEFAULT_TOOLSETS, TOOL_SPECS, TOOLSETS

    lines = []
    for name, description in TOOLSETS.items():
        tools = [spec.name for spec in TOOL_SPECS if spec.toolset == name]
        default = " [default]" if name in DEFAULT_TOOLSETS else ""
        lines.append(f"{name}{default} ({len(tools)} tools): {description}")
        lines.extend(f"    {tool}" for tool in tools)
    return "\n".join(lines)


def _megabytes(size: int) -> str:
    return f"{size / (1024 * 1024):.1f} MB"


def clean() -> int:
    """Delete every cached capture index."""
    from pcapiq.adapters.index.store import clear_cache
    from pcapiq.config.settings import Settings

    try:
        settings = Settings.from_env()
    except ConfigurationError as error:
        print(f"pcapiq: configuration error: {error.message}", file=sys.stderr)
        return 2
    deleted, freed = clear_cache(settings.cache_dir)
    print(f"Deleted {deleted} index file(s), freed {_megabytes(freed)} from {settings.cache_dir}")
    return 0


def doctor(toolsets: str | None) -> int:
    """Check every runtime requirement and print a readable report."""
    from pcapiq.adapters.index.fields import INDEX_FIELDS
    from pcapiq.adapters.index.store import cache_usage
    from pcapiq.adapters.tshark import TsharkClient
    from pcapiq.adapters.tshark.client import MINIMUM_TSHARK_VERSION
    from pcapiq.adapters.tshark.executable import find_capinfos
    from pcapiq.adapters.tshark.runner import ProcessRunner
    from pcapiq.api.tools import resolve_toolsets
    from pcapiq.api.tools.registry import enabled_specs
    from pcapiq.config.settings import Settings
    from pcapiq.config.thresholds import load_thresholds

    failures = 0

    def report(ok: bool, label: str, detail: str, warn_only: bool = False) -> None:
        nonlocal failures
        status = "ok" if ok else "warn" if warn_only else "FAIL"
        failures += 0 if ok or warn_only else 1
        print(f"[{status}] {label}: {detail}")

    print(f"pcapiq {__version__} on Python {platform.python_version()} ({platform.system()})")
    try:
        settings = Settings.from_env()
    except ConfigurationError as error:
        report(False, "settings", error.message)
        return 1

    try:
        enabled = resolve_toolsets(toolsets if toolsets is not None else settings.toolsets)
        report(True, "toolsets", f"{', '.join(enabled)} ({len(enabled_specs(enabled))} tools)")
    except ConfigurationError as error:
        report(False, "toolsets", error.message)

    try:
        load_thresholds(settings.thresholds_path)
        report(True, "thresholds", settings.thresholds_path or "defaults")
    except ConfigurationError as error:
        report(False, "thresholds", error.message)

    client = TsharkClient(ProcessRunner(min(settings.tshark_timeout, 60)), settings.tshark_path)
    minimum = ".".join(map(str, MINIMUM_TSHARK_VERSION))
    try:
        path = client.executable
        report(True, "tshark", f"{path} - {client.version()} (minimum {minimum})")
        report(True, "capinfos", find_capinfos(path))
        available = client.available_fields()
        missing = [field.column for field in INDEX_FIELDS if field.resolve(available) is None]
        detail = f"{len(INDEX_FIELDS) - len(missing)}/{len(INDEX_FIELDS)} index fields supported"
        if missing:
            detail += f"; unavailable in this TShark, left empty: {', '.join(missing)}"
        report(not missing, "dissector fields", detail, warn_only=True)
    except ApplicationError as error:
        report(False, "tshark", error.message)

    try:
        settings.cache_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=settings.cache_dir):
            pass
        report(True, "cache directory", str(settings.cache_dir))
        count, size = cache_usage(settings.cache_dir)
        report(
            True,
            "cache usage",
            f"{count} index file(s), {_megabytes(size)}; each is deleted "
            f"{settings.cache_ttl_seconds / 3600:g} h after it is built "
            f"(limit {_megabytes(settings.cache_max_bytes)}). "
            "Run 'pcapiq clean' to delete all now.",
        )
    except OSError as error:
        report(False, "cache directory", f"{settings.cache_dir} is not writable ({error})")

    print("All checks passed." if not failures else f"{failures} check(s) failed.")
    return 0 if not failures else 1


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="pcapiq",
        description="MCP server for Wi-Fi and network PCAP analysis. "
        "Without a command, serves MCP over stdio.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--toolsets",
        help="comma-separated toolsets to enable, or 'all' "
        "(default: PCAPIQ_TOOLSETS, else core,wifi)",
    )
    parser.add_argument(
        "--list-toolsets", action="store_true", help="print toolsets and their tools, then exit"
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=["serve", "doctor", "clean"],
        default="serve",
        help="serve (default); doctor: check TShark and configuration; "
        "clean: delete all cached capture indexes",
    )
    args = parser.parse_args(argv)

    if args.list_toolsets:
        print(_list_toolsets())
        return
    if args.command == "doctor":
        raise SystemExit(doctor(args.toolsets))
    if args.command == "clean":
        raise SystemExit(clean())

    # MCP stdio owns stdout; logs go to stderr.
    logging.basicConfig(
        level=os.environ.get("PCAPIQ_LOG_LEVEL", "INFO").upper(),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    from pcapiq.bootstrap import container
    from pcapiq.server import create_server

    try:
        server = create_server(args.toolsets)
        container()  # validate settings and delete expired indexes before serving
    except ConfigurationError as error:
        print(f"pcapiq: configuration error: {error.message}", file=sys.stderr)
        raise SystemExit(2) from error
    server.run(transport="stdio")
