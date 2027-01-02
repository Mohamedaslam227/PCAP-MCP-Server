"""Capture lifecycle MCP tools."""

from typing import Any

from pcapiq.bootstrap import container


def load_capture(file_path: str, capture_id: str = "") -> dict[str, Any]:
    """Register a local packet-capture file for analysis and return its capture ID.

    Call this before any tool that takes ``capture_id``. The server stores the
    resolved path and file metadata in memory; it never copies or modifies
    the file. Loading the same file again reports ``already_loaded``, or
    ``reloaded`` when the file has changed. An ID that already stands for
    another file is refused.
    Use an absolute path: paths are resolved by the server process.

    Args:
        file_path: Path to an existing ``.pcap`` or ``.pcapng`` file.
        capture_id: Optional name for the capture, such as ``office_wifi``.
            Defaults to the file name without its extension.

    Returns:
        Load status, capture ID, resolved path, file name, and size.
    """
    return container().capture.load(file_path, capture_id)


def list_loaded_captures() -> dict[str, Any]:
    """List every capture registered in the current MCP server session.

    Use this to discover available capture IDs or confirm load/reload/unload
    operations. It reads only in-memory metadata and never rescans capture
    contents. Decryption-key values are never returned.

    Returns:
        Capture count and metadata for each capture, including path, size,
        modification/load times, revision, and decryption-key configuration.
    """
    return container().capture.list_all()


def unload_capture(capture_id: str) -> dict[str, Any]:
    """Remove a loaded capture from the current server session.

    This forgets the capture metadata and any configured decryption keys, and
    deletes the capture's cached analysis index to free disk space. It never
    deletes or changes the source PCAP/PCAPNG file.

    Args:
        capture_id: ID previously supplied to ``load_capture``.

    Returns:
        The removed capture ID, an ``unloaded`` confirmation flag, and
        ``index_deleted``: whether its cached index file was deleted from disk.
    """
    return container().capture.unload(capture_id)


def reload_capture(
    capture_id: str,
    clear_decryption_keys: bool = False,
) -> dict[str, Any]:
    """Refresh a loaded capture after its source file changes.

    The tool verifies the original file again, updates its path, size,
    modification time, and load time, and increments the capture revision. It
    does not scan packets during the reload.

    Args:
        capture_id: ID of a currently loaded capture.
        clear_decryption_keys: When true, remove all keys stored for this
            capture. The default preserves them.

    Returns:
        Refreshed metadata, new revision number, and a ``reloaded`` flag.
    """
    return container().capture.reload(capture_id, clear_decryption_keys)


def set_decryption_keys(
    capture_id: str,
    keys: list[dict[str, str]],
    replace_existing: bool = True,
) -> dict[str, Any]:
    """Configure Wi-Fi decryption keys for later packet analysis.

    Keys exist only in server memory and are passed to TShark whenever the
    capture is read. Secret values are never included in tool responses or
    normal logs. Supported key types are ``wep``, ``wpa-pwd``, ``wpa-psk``,
    ``tk``, and ``msk``.

    Args:
        capture_id: ID of a currently loaded capture.
        keys: Key objects containing ``key_type`` and ``value``. For example,
            ``[{"key_type": "wpa-pwd", "value": "password:SSID"}]``.
        replace_existing: Replace existing keys when true; append when false.
            Passing an empty list with true clears all keys.

    Returns:
        Capture ID, configured key count, and key types. Values are omitted.
    """
    return container().capture.set_decryption_keys(capture_id, keys, replace_existing)
