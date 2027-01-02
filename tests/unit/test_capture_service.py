from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.schemas.errors import (
    CaptureNotFoundError,
    UnsupportedCaptureError,
    ValidationError,
)


class CaptureServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.service = CaptureService(
            InMemoryCaptureRepository(),
            CaptureFileSystem(),
        )
        self.temporary_directory = TemporaryDirectory()
        self.directory = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def make_capture(self, suffix: str = ".pcapng") -> Path:
        capture_file = self.directory / f"capture{suffix}"
        capture_file.write_bytes(b"capture")
        return capture_file

    def test_load_and_list_capture(self) -> None:
        loaded = self.service.load(str(self.make_capture()), " office ")
        captures = self.service.list_all()
        self.assertEqual(loaded["status"], "loaded")
        self.assertEqual(loaded["capture_id"], "office")
        self.assertEqual(captures["capture_count"], 1)

    def test_loading_same_id_is_idempotent(self) -> None:
        capture_file = self.make_capture(".pcap")
        self.service.load(str(capture_file), "office")
        result = self.service.load(str(capture_file), "office")
        self.assertEqual(result["status"], "already_loaded")

    def test_a_file_that_changed_is_read_again(self) -> None:
        capture_file = self.make_capture()
        self.service.load(str(capture_file))
        capture_file.write_bytes(b"a longer capture")
        result = self.service.load(str(capture_file))
        self.assertEqual((result["status"], result["file_size"]), ("reloaded", 16))

    def test_another_file_cannot_take_over_an_id(self) -> None:
        first = self.make_capture()
        other = self.directory / "other" / first.name
        other.parent.mkdir()
        other.write_bytes(b"another capture")
        self.service.load(str(first))
        with self.assertRaisesRegex(ValidationError, "already stands for another file"):
            self.service.load(str(other))
        self.assertEqual(self.service.load(str(other), "second")["status"], "loaded")

    def test_capture_id_defaults_to_file_name(self) -> None:
        loaded = self.service.load(str(self.make_capture(".pcap")), " ")
        self.assertEqual(loaded["capture_id"], "capture")

    def test_unsupported_suffix_is_rejected(self) -> None:
        with self.assertRaises(UnsupportedCaptureError):
            self.service.load(str(self.make_capture(".txt")))

    def test_unknown_capture_has_specific_error(self) -> None:
        with self.assertRaises(CaptureNotFoundError):
            self.service.unload("missing")


if __name__ == "__main__":
    unittest.main()
