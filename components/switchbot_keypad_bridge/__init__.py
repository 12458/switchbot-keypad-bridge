"""ESPHome integration: SwitchBot Keypad Bridge.

This external component emulates a SwitchBot Lock BLE peripheral so a linked
SwitchBot Keypad can deliver encrypted unlock/lock commands. The bridge
authenticates and decrypts the frames using ESP-IDF's AES-128-GCM engine and
exposes the decoded commands through two surfaces:

- A standard ESPHome ``event`` entity (``Lock``/``Unlock``/``Doorbell`` types).
- ESPHome automation triggers (``on_lock`` / ``on_unlock`` / ``on_doorbell``).
  ``on_unlock`` receives the unlock ``method`` and credential ``index`` as
  arguments; the others take none.

The keypad is linked automatically from its own communication key, supplied
through ``!secret`` values (``keypad_mac``, ``keypad_key_id``, ``keypad_key``).
The bridge's AES session key is generated on the device on first boot and kept
in NVS — it is never part of the YAML configuration.
"""

from __future__ import annotations

import logging
import re

import esphome.codegen as cg
import esphome.config_validation as cv
import esphome.final_validate as fv
from esphome import automation
from esphome.components import button, event, sensor, text_sensor
from esphome.components.esp32 import (
    add_idf_component,
    add_idf_sdkconfig_option,
    include_builtin_idf_component,
)
from esphome.const import (
    CONF_ID,
    CONF_TRIGGER_ID,
    DEVICE_CLASS_BATTERY,
    ENTITY_CATEGORY_CONFIG,
    ENTITY_CATEGORY_DIAGNOSTIC,
    STATE_CLASS_MEASUREMENT,
    UNIT_PERCENT,
)
from esphome.core import CORE, TimePeriod

LOGGER = logging.getLogger(__name__)

CODEOWNERS = ["@pierluigizagaria"]
DEPENDENCIES = ["esp32"]
AUTO_LOAD = ["event", "text_sensor", "button", "sensor"]
MULTI_CONF = False

CONF_KEYPAD_ACTION = "keypad_action"
CONF_KEYPAD = "keypad"
CONF_KEYPAD_BATTERY_LEVEL = "keypad_battery_level"
CONF_BATTERY_SCAN_INTERVAL = "battery_scan_interval"
CONF_REARM_AFTER = "rearm_after"
CONF_IV_EXPIRE_AFTER = "iv_expire_after"
CONF_ALLOW_LEGACY_CTR = "allow_legacy_ctr"
CONF_RESET_BUTTON = "reset_button"
CONF_ON_LOCK = "on_lock"
CONF_ON_UNLOCK = "on_unlock"
CONF_ON_DOORBELL = "on_doorbell"
CONF_KEYPAD_MAC = "keypad_mac"
CONF_KEYPAD_KEY_ID = "keypad_key_id"
CONF_KEYPAD_KEY = "keypad_key"



switchbot_keypad_bridge_ns = cg.esphome_ns.namespace("switchbot_keypad_bridge")
SwitchbotKeypadBridge = switchbot_keypad_bridge_ns.class_(
    "SwitchbotKeypadBridge", cg.Component
)
ResetButton = switchbot_keypad_bridge_ns.class_("ResetButton", button.Button)
RearmAction = switchbot_keypad_bridge_ns.class_("RearmAction", automation.Action)
LockTrigger = switchbot_keypad_bridge_ns.class_(
    "LockTrigger", automation.Trigger.template()
)
UnlockTrigger = switchbot_keypad_bridge_ns.class_(
    "UnlockTrigger", automation.Trigger.template(cg.std_string, cg.int_)
)
DoorbellTrigger = switchbot_keypad_bridge_ns.class_(
    "DoorbellTrigger", automation.Trigger.template()
)


_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_KEY_ID_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_KEY_RE = re.compile(r"^[0-9A-Fa-f]{32}$")


def _keypad_mac(value):
    value = cv.string_strict(value).strip()
    if not _MAC_RE.match(value):
        raise cv.Invalid("keypad_mac must look like B0:E9:FE:AA:BB:CC")
    return value.replace("-", ":").upper()


def _keypad_key_id(value):
    value = cv.string_strict(value).strip()
    if not _KEY_ID_RE.match(value):
        raise cv.Invalid("keypad_key_id must be one byte in hex, e.g. e3")
    return int(value, 16)


def _keypad_key(value):
    value = cv.string_strict(value).strip()
    if not _KEY_RE.match(value):
        raise cv.Invalid("keypad_key must be 32 hex characters (16 bytes)")
    return bytes.fromhex(value)


CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(SwitchbotKeypadBridge),
        # The keypad's own communication key (SwitchBot-issued), normally
        # supplied with !secret. Used to link the keypad automatically.
        cv.Required(CONF_KEYPAD_MAC): _keypad_mac,
        cv.Required(CONF_KEYPAD_KEY_ID): _keypad_key_id,
        cv.Required(CONF_KEYPAD_KEY): _keypad_key,
        cv.Optional(CONF_KEYPAD_ACTION): event.event_schema(icon="mdi:gesture-tap"),
        cv.Optional(CONF_KEYPAD): text_sensor.text_sensor_schema(
            icon="mdi:lock-smart",
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
        ),
        # The keypad broadcasts its battery in its BLE advertisement; the
        # bridge picks it up with a short background scan once per interval.
        cv.Optional(CONF_KEYPAD_BATTERY_LEVEL): sensor.sensor_schema(
            unit_of_measurement=UNIT_PERCENT,
            device_class=DEVICE_CLASS_BATTERY,
            state_class=STATE_CLASS_MEASUREMENT,
            entity_category=ENTITY_CATEGORY_DIAGNOSTIC,
            accuracy_decimals=0,
        ),
        cv.Optional(
            CONF_BATTERY_SCAN_INTERVAL, default="15min"
        ): cv.positive_time_period_milliseconds,
        cv.Optional(
            CONF_REARM_AFTER, default="20s"
        ): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(max=TimePeriod(milliseconds=0x7FFFFFFF)),
        ),
        # How long the session IV stays valid after the keypad disconnects.
        # The keypad asks for a fresh IV on every connection, so a longer life
        # only widens the window for replaying a sniffed frame. 0s keeps the IV
        # until the next request (the previous behaviour).
        cv.Optional(CONF_IV_EXPIRE_AFTER, default="5s"): cv.All(
            cv.positive_time_period_milliseconds,
            cv.Range(max=TimePeriod(milliseconds=0x7FFFFFFF)),
        ),
        # INSECURE. Accept keypads still on pre-CVE-2026-8374 firmware that only
        # speak unauthenticated AES-128-CTR. GCM stays preferred: CTR is used
        # only if the keypad offers nothing else when linking.
        cv.Optional(CONF_ALLOW_LEGACY_CTR, default=False): cv.boolean,
        cv.Optional(CONF_RESET_BUTTON): button.button_schema(
            ResetButton,
            entity_category=ENTITY_CATEGORY_CONFIG,
            icon="mdi:restart",
        ),
        cv.Optional(CONF_ON_LOCK): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(LockTrigger)}
        ),
        cv.Optional(CONF_ON_UNLOCK): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(UnlockTrigger)}
        ),
        cv.Optional(CONF_ON_DOORBELL): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(DoorbellTrigger)}
        ),
    }
).extend(cv.COMPONENT_SCHEMA)


_INCOMPATIBLE_COMPONENTS = [
    "esp32_ble",
    "esp32_improv",
    "esp32_ble_beacon",
    "esp32_ble_client",
    "esp32_ble_tracker",
    "esp32_ble_server",
]


def _final_validate(config):
    full_config = fv.full_config.get()

    if CORE.is_esp32:
        conflicting = [c for c in _INCOMPATIBLE_COMPONENTS if c in full_config]
        if conflicting:
            raise cv.Invalid(
                "switchbot_keypad_bridge uses NimBLE directly and is incompatible with "
                "the ESPHome BLE stack. Remove these components from your configuration: "
                + ", ".join(conflicting)
            )

        if "psram" not in full_config:
            LOGGER.warning(
                "switchbot_keypad_bridge: consider enabling PSRAM if available — "
                "NimBLE benefits from the extra heap."
            )

    return config


FINAL_VALIDATE_SCHEMA = _final_validate


@automation.register_action(
    "switchbot_keypad_bridge.rearm",
    RearmAction,
    cv.maybe_simple_value(
        {cv.Required(CONF_ID): cv.use_id(SwitchbotKeypadBridge)}, key=CONF_ID
    ),
    synchronous=True,
)
async def rearm_to_code(config, action_id, template_arg, args):
    parent = await cg.get_variable(config[CONF_ID])
    return cg.new_Pvariable(action_id, template_arg, parent)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_rearm_after(config[CONF_REARM_AFTER].total_milliseconds))
    cg.add(var.set_iv_expire_after(config[CONF_IV_EXPIRE_AFTER].total_milliseconds))
    cg.add(var.set_allow_legacy_ctr(config[CONF_ALLOW_LEGACY_CTR]))
    cg.add(var.set_keypad_mac(config[CONF_KEYPAD_MAC]))
    cg.add(var.set_keypad_key_id(config[CONF_KEYPAD_KEY_ID]))
    cg.add(var.set_keypad_key(cg.ArrayInitializer(*list(config[CONF_KEYPAD_KEY]))))

    if keypad_conf := config.get(CONF_KEYPAD_ACTION):
        keypad = await event.new_event(
            keypad_conf, event_types=["Lock", "Unlock", "Doorbell"]
        )
        cg.add(var.set_keypad_event(keypad))

    if keypad_sensor_conf := config.get(CONF_KEYPAD):
        sens = await text_sensor.new_text_sensor(keypad_sensor_conf)
        cg.add(var.set_keypad_text_sensor(sens))

    if battery_conf := config.get(CONF_KEYPAD_BATTERY_LEVEL):
        batt = await sensor.new_sensor(battery_conf)
        cg.add(var.set_keypad_battery_level_sensor(batt))

    if config.get(CONF_KEYPAD_BATTERY_LEVEL):
        cg.add(
            var.set_battery_scan_interval(
                config[CONF_BATTERY_SCAN_INTERVAL].total_milliseconds
            )
        )

    if button_conf := config.get(CONF_RESET_BUTTON):
        btn = await button.new_button(button_conf)
        await cg.register_parented(btn, config[CONF_ID])

    for trig_conf in config.get(CONF_ON_LOCK, []):
        trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID], var)
        await automation.build_automation(trig, [], trig_conf)

    for trig_conf in config.get(CONF_ON_UNLOCK, []):
        trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID], var)
        await automation.build_automation(
            trig, [(cg.std_string, "method"), (cg.int_, "index")], trig_conf
        )

    for trig_conf in config.get(CONF_ON_DOORBELL, []):
        trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID], var)
        await automation.build_automation(trig, [], trig_conf)

    # NimBLE C++ wrapper, pulled as ESP-IDF managed component (no Python deps).
    add_idf_component(
        name="esp-nimble-cpp",
        repo="https://github.com/h2zero/esp-nimble-cpp.git",
        ref="2.6.0",
    )

    # Switch the BT stack from Bluedroid to NimBLE.
    add_idf_sdkconfig_option("CONFIG_BT_ENABLED", True)
    add_idf_sdkconfig_option("CONFIG_BT_BLUEDROID_ENABLED", False)
    add_idf_sdkconfig_option("CONFIG_BT_NIMBLE_ENABLED", True)
    add_idf_sdkconfig_option("CONFIG_BT_NIMBLE_MAX_CONNECTIONS", 3)

    # Silence the NimBLE logger to keep heap and serial noise to a minimum.
    add_idf_sdkconfig_option("CONFIG_NIMBLE_CPP_LOG_LEVEL", 0)
    add_idf_sdkconfig_option("CONFIG_BT_NIMBLE_LOG_LEVEL", 0)
    add_idf_sdkconfig_option("CONFIG_BT_NIMBLE_LOG_LEVEL_NONE", True)

    # ESPHome excludes some built-in IDF components by default; re-enable the
    # one whose headers this component uses directly (NimBLE host).
    include_builtin_idf_component("bt")
