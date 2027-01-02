"""Run Wireshark command-line tools with timeouts and without secrets in argv.

Decryption keys are written to an ``80211_keys`` file inside a private
temporary Wireshark configuration directory (``WIRESHARK_CONFIG_DIR``) for
the lifetime of one TShark process, instead of being passed with ``-o`` on
the command line, where other local users could read them from the process
list.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
from typing import BinaryIO

from pcapiq.schemas.errors import TsharkExecutionError, TsharkTimeoutError
from pcapiq.schemas.models import DecryptionKey

from .executable import creation_flags

KEYS_FILE_NAME = "80211_keys"
MAX_REASON_CHARS = 2000
# TShark reads such a file up to the problem, prints every packet, and then reports an error.
INCOMPLETE_FILES = {
    "appears to have been cut short": (
        "The file ends in the middle of a packet: the recording was interrupted, or the file was "
        "not copied completely. Everything before that was read."
    ),
    "appears to be damaged or corrupt": (
        "The file is damaged. Only the packets before the damage were read."
    ),
}
IncompleteHandler = Callable[[str], None]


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
    """Start a subprocess, stream its stdout, and enforce a wall-clock timeout.

    Captures are given to TShark on stdin (``-r -``) from a file Python opened,
    and exports are read back from stdout (``-w -``). TShark then never opens
    user paths itself, which confined installs require: Ubuntu 26.04's AppArmor
    profile only lets ``/usr/bin/tshark`` read files under ``/tmp``.
    """

    def __init__(self, timeout_seconds: float) -> None:
        self.timeout_seconds = timeout_seconds

    def iter_lines(
        self,
        command: list[str],
        *,
        stdin_path: Path | None = None,
        env: Mapping[str, str] | None = None,
        label: str = "TShark",
        hide_reason: bool = False,
        on_incomplete: IncompleteHandler | None = None,
    ) -> Iterator[str]:
        """Yield stdout lines. Closing the iterator early stops the process.

        ``stdin_path`` is opened here and connected to the process's stdin.
        Raises ``TsharkTimeoutError`` when the timeout expires and
        ``TsharkExecutionError`` when the process exits with an error after
        producing all of its output. When only the end of the capture file is
        missing or damaged, ``on_incomplete`` is told instead, if given.
        """
        stdin_file = _open_input(stdin_path, label)
        stderr_file = tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace")  # noqa: SIM115 - closed in finally after the generator ends
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                stdin=stdin_file if stdin_file is not None else subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=dict(env) if env is not None else None,
                creationflags=creation_flags(),
            )
        except (OSError, ValueError) as error:  # ValueError: a NUL character in an argument
            stderr_file.close()
            if stdin_file is not None:
                stdin_file.close()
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
            if stdin_file is not None:
                stdin_file.close()
            stderr_file.seek(0)
            reason = stderr_file.read().strip()[:MAX_REASON_CHARS]
            stderr_file.close()

        self._check(label, timed_out.is_set(), return_code, reason, hide_reason, on_incomplete)

    def run(
        self,
        command: list[str],
        *,
        stdin_path: Path | None = None,
        env: Mapping[str, str] | None = None,
        label: str = "TShark",
        hide_reason: bool = False,
        on_incomplete: IncompleteHandler | None = None,
    ) -> str:
        return "".join(
            self.iter_lines(
                command,
                stdin_path=stdin_path,
                env=env,
                label=label,
                hide_reason=hide_reason,
                on_incomplete=on_incomplete,
            )
        )

    def write_to(
        self,
        command: list[str],
        destination: Path,
        *,
        stdin_path: Path,
        env: Mapping[str, str] | None = None,
        label: str = "TShark",
        hide_reason: bool = False,
        on_incomplete: IncompleteHandler | None = None,
    ) -> None:
        """Run a command whose binary stdout is written to ``destination``."""
        stdin_file = _open_input(stdin_path, label)
        assert stdin_file is not None
        with (
            stdin_file,
            destination.open("wb") as sink,
            tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="replace") as stderr_file,
        ):
            try:
                process = subprocess.Popen(
                    command,
                    stdin=stdin_file,
                    stdout=sink,
                    stderr=stderr_file,
                    env=dict(env) if env is not None else None,
                    creationflags=creation_flags(),
                )
            except (OSError, ValueError) as error:
                raise TsharkExecutionError(f"{label} could not be started") from error
            timed_out = False
            try:
                return_code: int | None = process.wait(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                timed_out, return_code = True, None
            stderr_file.seek(0)
            reason = stderr_file.read().strip()[:MAX_REASON_CHARS]
        self._check(label, timed_out, return_code, reason, hide_reason, on_incomplete)

    def _check(
        self,
        label: str,
        timed_out: bool,
        return_code: int | None,
        reason: str,
        hide_reason: bool,
        on_incomplete: IncompleteHandler | None,
    ) -> None:
        if timed_out:
            raise TsharkTimeoutError(
                f"{label} did not finish within {self.timeout_seconds:g} seconds",
                details={
                    "timeout_seconds": self.timeout_seconds,
                    "hint": "Narrow the request with a display filter, or raise PCAPIQ_TIMEOUT.",
                },
            )
        if return_code:
            problem = next(
                (text for sign, text in INCOMPLETE_FILES.items() if sign in reason), None
            )
            if problem is not None and on_incomplete is not None:
                on_incomplete(problem)
                return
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


def _open_input(path: Path | None, label: str) -> BinaryIO | None:
    """Open a capture for a child process's stdin."""
    if path is None:
        return None
    try:
        return path.open("rb")
    except OSError as error:
        raise TsharkExecutionError(
            f"{label} input could not be opened",
            details={"reason": f"{path}: {error.strerror or error}"},
        ) from error
