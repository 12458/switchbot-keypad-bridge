"""Run with: python -m unittest discover -s tests -p test_rearm_config.py."""

import importlib.util
from pathlib import Path
import unittest

import esphome.config_validation as cv


COMPONENT = (
    Path(__file__).resolve().parents[1]
    / "components/switchbot_keypad_bridge/__init__.py"
)
spec = importlib.util.spec_from_file_location("switchbot_keypad_bridge", COMPONENT)
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


KEYPAD = {
    "keypad_mac": "b0:e9:fe:aa:bb:cc",
    "keypad_key_id": "e3",
    "keypad_key": "00112233445566778899aabbccddeeff",
}


class RearmConfigurationTest(unittest.TestCase):
    def test_timer_defaults_to_twenty_seconds(self):
        config = bridge.CONFIG_SCHEMA(dict(KEYPAD))
        self.assertEqual(config["rearm_after"].total_milliseconds, 20000)

    def test_custom_delay_and_explicit_disable(self):
        for value, expected in [("20s", 20000), ("1250ms", 1250), ("0s", 0)]:
            with self.subTest(value=value):
                config = bridge.CONFIG_SCHEMA({**KEYPAD, "rearm_after": value})
                self.assertEqual(config["rearm_after"].total_milliseconds, expected)

    def test_invalid_delays_are_rejected(self):
        # Do not let large durations silently truncate to the device's uint32_t.
        for value in ["-1s", "100us", "30d", "not-a-duration"]:
            with self.subTest(value=value):
                with self.assertRaises(cv.Invalid):
                    bridge.CONFIG_SCHEMA({**KEYPAD, "rearm_after": value})


class IvExpiryConfigurationTest(unittest.TestCase):
    def test_defaults_to_five_seconds(self):
        config = bridge.CONFIG_SCHEMA(dict(KEYPAD))
        self.assertEqual(config["iv_expire_after"].total_milliseconds, 5000)

    def test_custom_and_disabled(self):
        for value, expected in [("10s", 10000), ("0s", 0)]:
            with self.subTest(value=value):
                config = bridge.CONFIG_SCHEMA({**KEYPAD, "iv_expire_after": value})
                self.assertEqual(config["iv_expire_after"].total_milliseconds, expected)

    def test_invalid_values_are_rejected(self):
        for value in ["-1s", "30d", "soon"]:
            with self.subTest(value=value):
                with self.assertRaises(cv.Invalid):
                    bridge.CONFIG_SCHEMA({**KEYPAD, "iv_expire_after": value})


class KeypadCredentialsTest(unittest.TestCase):
    def test_credentials_are_normalised(self):
        config = bridge.CONFIG_SCHEMA(dict(KEYPAD))
        self.assertEqual(config["keypad_mac"], "B0:E9:FE:AA:BB:CC")
        self.assertEqual(config["keypad_key_id"], 0xE3)
        self.assertEqual(config["keypad_key"], bytes(range(0, 256, 0x11)))

    def test_credentials_are_required(self):
        for field in KEYPAD:
            with self.subTest(field=field):
                partial = {k: v for k, v in KEYPAD.items() if k != field}
                with self.assertRaises(cv.Invalid):
                    bridge.CONFIG_SCHEMA(partial)

    def test_malformed_credentials_are_rejected(self):
        bad = {
            "keypad_mac": ["B0:E9:FE", "not a mac", "B0:E9:FE:AA:BB:CC:DD"],
            "keypad_key_id": ["e", "e8e8", "zz"],
            "keypad_key": ["00" * 15, "00" * 17, "zz" * 16],
        }
        for field, values in bad.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    with self.assertRaises(cv.Invalid):
                        bridge.CONFIG_SCHEMA({**KEYPAD, field: value})


if __name__ == "__main__":
    unittest.main()
