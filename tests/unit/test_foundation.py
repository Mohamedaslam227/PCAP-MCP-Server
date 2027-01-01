import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pcapiq.adapters.index.fields import (
    INDEX_FIELDS,
    to_bool,
    to_int,
    to_int_list,
    to_mac,
    to_ssid,
)
from pcapiq.adapters.tshark.parsers import flatten_json_layer, parse_field_list
from pcapiq.adapters.tshark.runner import KEYS_FILE_NAME, decryption_environment
from pcapiq.api.tools.registry import (
    DEFAULT_TOOLSETS,
    TOOL_SPECS,
    TOOLSETS,
    enabled_specs,
    register_tools,
    resolve_toolsets,
)
from pcapiq.application.services.wifi_service import band_for, security_label
from pcapiq.config.settings import Settings
from pcapiq.config.thresholds import DEFAULT_THRESHOLDS, load_thresholds
from pcapiq.schemas.errors import ConfigurationError
from pcapiq.schemas.models import DecryptionKey


class ToolsetTests(unittest.TestCase):
    def test_default_is_core_and_wifi(self) -> None:
        self.assertEqual(resolve_toolsets(None), DEFAULT_TOOLSETS)
        self.assertEqual(resolve_toolsets(""), DEFAULT_TOOLSETS)

    def test_core_is_always_enabled(self) -> None:
        self.assertEqual(resolve_toolsets("packets"), ("core", "packets"))

    def test_all_enables_everything(self) -> None:
        self.assertEqual(set(resolve_toolsets("all")), set(TOOLSETS))
        self.assertEqual(len(enabled_specs(resolve_toolsets("all"))), len(TOOL_SPECS))

    def test_unknown_toolset_is_a_clear_error(self) -> None:
        with self.assertRaises(ConfigurationError) as raised:
            resolve_toolsets("core,wfi")
        self.assertIn("wfi", raised.exception.message)

    def test_every_tool_belongs_to_a_known_toolset_once(self) -> None:
        names = [spec.name for spec in TOOL_SPECS]
        self.assertEqual(len(names), len(set(names)))
        for spec in TOOL_SPECS:
            self.assertIn(spec.toolset, TOOLSETS)

    def test_register_only_enabled_tools_with_annotations(self) -> None:
        registered: list[tuple[str, object]] = []

        class FakeServer:
            def tool(self, **options):  # type: ignore[no-untyped-def]
                def decorator(function):  # type: ignore[no-untyped-def]
                    registered.append((function.__name__, options))
                    return function

                return decorator

        register_tools(FakeServer(), "core")
        names = {name for name, _ in registered}
        self.assertIn("load_capture", names)
        self.assertNotIn("get_wifi_networks", names)
        self.assertNotIn("export_filtered_capture", names)
        options = dict(registered)["get_capture_overview"]
        self.assertTrue(options["annotations"].read_only_hint)
        self.assertEqual(options["title"], "Get capture overview")

    def test_export_is_marked_destructive(self) -> None:
        spec = next(item for item in TOOL_SPECS if item.name == "export_filtered_capture")
        self.assertFalse(spec.annotations().read_only_hint)
        self.assertTrue(spec.annotations().destructive_hint)


class ThresholdTests(unittest.TestCase):
    def test_defaults(self) -> None:
        self.assertEqual(load_thresholds(None), dict(DEFAULT_THRESHOLDS))

    def write(self, text: str) -> str:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "t.toml"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_override_table_and_top_level(self) -> None:
        self.assertEqual(
            load_thresholds(self.write("[thresholds]\nlow_signal_dbm = -67\n"))["low_signal_dbm"],
            -67,
        )
        self.assertEqual(
            load_thresholds(self.write("high_retry_rate = 0.2\n"))["high_retry_rate"], 0.2
        )

    def test_rejects_unknown_and_non_numeric(self) -> None:
        with self.assertRaises(ConfigurationError):
            load_thresholds(self.write("[thresholds]\nlow_signal = -67\n"))
        with self.assertRaises(ConfigurationError):
            load_thresholds(self.write('[thresholds]\nlow_signal_dbm = "-67"\n'))
        with self.assertRaises(ConfigurationError):
            load_thresholds("does-not-exist.toml")


class SettingsTests(unittest.TestCase):
    def test_reads_environment(self) -> None:
        settings = Settings.from_env(
            {"PCAPIQ_TIMEOUT": "30", "PCAPIQ_TOOLSETS": "all", "PCAPIQ_CACHE_DIR": "cache"}
        )
        self.assertEqual(settings.tshark_timeout, 30)
        self.assertEqual(settings.toolsets, "all")
        self.assertEqual(settings.cache_dir, Path("cache"))
        self.assertEqual(settings.cache_ttl_seconds, 24 * 3600)

    def test_cache_ttl_hours(self) -> None:
        settings = Settings.from_env({"PCAPIQ_CACHE_TTL_HOURS": "6"})
        self.assertEqual(settings.cache_ttl_seconds, 6 * 3600)
        with self.assertRaises(ConfigurationError):
            Settings.from_env({"PCAPIQ_CACHE_TTL_HOURS": "0"})

    def test_rejects_bad_timeout(self) -> None:
        with self.assertRaises(ConfigurationError):
            Settings.from_env({"PCAPIQ_TIMEOUT": "soon"})


class DecryptionEnvironmentTests(unittest.TestCase):
    def test_no_keys_uses_normal_profile(self) -> None:
        with decryption_environment(()) as (arguments, environment):
            self.assertEqual(arguments, [])
            self.assertIsNone(environment)

    def test_keys_go_to_private_file_not_arguments(self) -> None:
        keys = (DecryptionKey("wpa-pwd", "secret:MySSID"), DecryptionKey("wpa-psk", "ab" * 32))
        with decryption_environment(keys) as (arguments, environment):
            self.assertNotIn("secret", " ".join(arguments))
            directory = Path(environment["WIRESHARK_CONFIG_DIR"])
            content = (directory / KEYS_FILE_NAME).read_text(encoding="utf-8")
            self.assertEqual(content, f'"wpa-pwd","secret:MySSID"\n"wpa-psk","{"ab" * 32}"\n')
            if os.name != "nt":
                self.assertEqual((directory / KEYS_FILE_NAME).stat().st_mode & 0o777, 0o600)
        self.assertFalse(directory.exists())


class FieldConversionTests(unittest.TestCase):
    def test_field_falls_back_to_older_tshark_name(self) -> None:
        he_mcs = next(field for field in INDEX_FIELDS if field.column == "mcs_he")
        self.assertEqual(he_mcs.resolve({"wlan_radio.11ax.mcs"}), "wlan_radio.11ax.mcs")
        # TShark 4.4 and older only have the radiotap field.
        self.assertEqual(
            he_mcs.resolve({"radiotap.he.data_3.data_mcs"}), "radiotap.he.data_3.data_mcs"
        )
        self.assertIsNone(he_mcs.resolve(set()))

    def test_ssid(self) -> None:
        self.assertEqual(to_ssid("436f72704e6574"), "CorpNet")
        self.assertEqual(to_ssid("<MISSING>"), "")
        self.assertEqual(to_ssid("000000"), "")
        self.assertIsNone(to_ssid(""))

    def test_numbers_flags_and_macs(self) -> None:
        self.assertEqual(to_int("0x0008"), 8)
        self.assertEqual(to_int("-50,-52"), -50)
        self.assertEqual(to_bool("True"), 1)
        self.assertEqual(to_bool("False"), 0)
        self.assertIsNone(to_bool(""))
        self.assertEqual(to_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(to_int_list("2,8,2"), "2,8")

    def test_security_and_band(self) -> None:
        self.assertEqual(security_label(True, {2, 8}, False), "WPA2/WPA3-Personal (transition)")
        self.assertEqual(security_label(True, {8}, False), "WPA3-Personal (SAE)")
        self.assertEqual(security_label(True, set(), True), "WPA (legacy)")
        self.assertEqual(security_label(True, set(), False), "WEP")
        self.assertEqual(security_label(False, set(), False), "Open")
        self.assertEqual(band_for(5955), "6 GHz")


class ParserTests(unittest.TestCase):
    def test_field_list(self) -> None:
        lines = ["P\tIEEE 802.11\twlan\n", "F\tRetry\twlan.fc.retry\tFT_BOOLEAN\twlan\n"]
        self.assertEqual(parse_field_list(lines), frozenset({"wlan.fc.retry"}))

    def test_flatten_json_layer(self) -> None:
        layer = {
            "wlan.fc.type_subtype": "0x0008",
            "wlan.fc_tree": {"wlan.fc.retry": "0"},
            "wlan.tagged.all": {"wlan.tag": [{"wlan.tag.number": "0"}, {"wlan.tag.number": "1"}]},
        }
        self.assertEqual(
            flatten_json_layer(layer),
            {"wlan.fc.type_subtype": "0x0008", "wlan.fc.retry": "0", "wlan.tag.number": ["0", "1"]},
        )


if __name__ == "__main__":
    unittest.main()
