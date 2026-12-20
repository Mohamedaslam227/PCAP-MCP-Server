"""Run Wireshark command-line tools with timeouts and without secrets in argv.

Decryption keys are written to an ``80211_keys`` file inside a private
temporary Wireshark configuration directory (``WIRESHARK_CONFIG_DIR``) for
the lifetime of one TShark process, instead of being passed with ``-o`` on
the command line, where other local users could read them from the process
list.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading

from pcapiq.schemas.errors import TsharkExecutionError, TsharkTimeoutError
from pcapiq.schemas.models import DecryptionKey

from .executable import creation_flags

KEYS_FILE_NAME = "80211_keys"
MAX_REASON_CHARS = 2000


@contextmanager
def decryption_environment(
    keys: tuple[DecryptionKey, ...],
) -> Iterator[tuple[list[str], dict[str, str] | None]]:
    """Yield extra TShark arguments and process environment for ``keys``.

    With no keys this yields ``([], None)`` and the user's normal Wireshark
    profile is used. With keys, a private directory holding only the key file
    is created and removed again when the context exits.
    """
    if not keys:
        yield [], None
        return

    directory = tempfile.mkdtemp(prefix="pcapiq-keys-")
    try:
        key_file = Path(directory) / KEYS_FILE_NAME
        descriptor = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            for key in keys:
                handle.write(f'"{key.key_type}","{key.value}"\n')
        environment = dict(os.environ)
        environment["WIRESHARK_CONFIG_DIR"] = directory
        yield ["-o", "wlan.enable_decryption:TRUE"], environment
    finally:
        shutil.rmtree(directory, ignore_errors=True)


class ProcessRunner:
    """Start a subprocess, stream its stdout, and enforce a wall-clock timeout."""

    def __init__(self, timeout_seconds: float) -> None:
        self.timeout_seconds = timeout_seconds

    def iter_lines(
        self,
        command: list[str],
        *,
        env: Mapping[str, str] | None = None,
        label: str = "TShark",
        hide_reason: bool = False,
    ) -> Iterator[str]:
        """Yield stdout lines. Closing the iterator early stops the process.

        Raises ``TsharkTimeoutError`` when the timeout expires and
        ``TsharkExecutionError`` when the process exits with an error after
        producing all of its output.
        """
        stderr_file = tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace")  # noqa: SIM115 - closed in finally after the generator ends
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=dict(env) if env is not None else None,
                creationflags=creation_flags(),
            )
        except OSError as error:
            stderr_file.close()
            raise TsharkExecutionError(f"{label} could not be started") from error

        timed_out = threading.Event()

        def on_timeout() -> None:
            timed_out.set()
            process.kill()

        timer = threading.Timer(self.timeout_seconds, on_timeout)
        timer.daemon = True
        timer.start()

        return_code: int | None = None
        try:
            assert process.stdout is not None
            yield from process.stdout
            return_code = process.wait()
        finally:
            timer.cancel()
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            stderr_file.seek(0)
            reason = stderr_file.read().strip()[:MAX_REASON_CHARS]
            stderr_file.close()

        if timed_out.is_set():
            raise TsharkTimeoutError(
                f"{label} did not finish within {self.timeout_seconds:g} seconds",
                details={
                    "timeout_seconds": self.timeout_seconds,
                    "hint": "Narrow the request with a display filter, or raise PCAPIQ_TIMEOUT.",
                },
            )
        if return_code:
            raise TsharkExecutionError(
                f"{label} failed",
                details={
                    "exit_code": return_code,
                    "reason": (
                        f"{label} reported an error while decryption was configured"
                        if hide_reason
                        else reason or "Unknown error"
                    ),
                },
            )

    def run(
        self,
        command: list[str],
        *,
        env: Mapping[str, str] | None = None,
        label: str = "TShark",
        hide_reason: bool = False,
    ) -> str:
        return "".join(self.iter_lines(command, env=env, label=label, hide_reason=hide_reason))
