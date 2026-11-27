# SwitchBot Keypad Bridge

Use a SwitchBot Keypad locally with Home Assistant — no SwitchBot Lock and no cloud required.

An ESP32 impersonates a SwitchBot Lock over Bluetooth LE. Your keypad links to the ESP32 and sends PIN, fingerprint, NFC, face, palm, lock, and doorbell events directly to Home Assistant.

> Fork of [pierluigizagaria/switchbot-keypad-bridge](https://github.com/pierluigizagaria/switchbot-keypad-bridge).

## What changed in this fork

- **AES-128-GCM by default (CVE-2026-8374):** Both bridges use SwitchBot's AES-128-GCM protocol. The ESP32 bridge can optionally accept keypads still on legacy AES-CTR firmware via `allow_legacy_ctr` (off by default, insecure). The PC bridge is GCM-only.
- **Hardened BLE session:** Verifies the 2-byte GCM tag in constant time, increments the 12-byte IV on every command, wipes live IVs + disconnects + backs off (2 s to 60 s) on any tag mismatch, admits only the paired keypad's address (one connection at a time), expires the IV after disconnect (`iv_expire_after`, default `5s`), and ignores IV requests for other key slots.
- **Simpler keypad-only firmware:** Removed the physical-lock relay, web setup wizard, and SwitchBot cloud login. The ESP32 links the keypad directly from `secrets.yaml`.
- **Safer defaults & current deps:** Sample config enables ESPHome API encryption, logs at `DEBUG` (not `VERBOSE`), targets a generic ESP32-S3 N16R8 board, builds from the local `components/` folder, works with ESPHome 2026.11+, and upgrades `esp-nimble-cpp` to `2.6.0`.
- **Linux/BlueZ PC bridge (`pc/`):** Added `skbridge`, a Python proof-of-concept bridge with the same AES-128-GCM session logic (see [`pc/README.md`](pc/README.md)).

## Requirements

- An ESP32 (ESP-IDF + NimBLE; cannot coexist with ESPHome's `esp32_ble*` components)
- A SwitchBot Keypad running **AES-128-GCM firmware** ([CVE-2026-8374](https://app.opencve.io/cve/CVE-2026-8374)), or an older keypad if you enable `allow_legacy_ctr` (see Security):
  - Keypad / Keypad Touch: **≥ V2.9**
  - Keypad Vision: **≥ V2.5**
  - Keypad Vision Pro: **≥ V1.0**
- The keypad's communication key (`mac`, `key_id`, `encryption_key`), obtained once via [`pySwitchbot`](https://github.com/sblibs/pySwitchbot) or `opensb` (`~/.config/opensb/keypad.json`)

## Quick start

### 1. Create `secrets.yaml`

Copy `secrets.example.yaml` to `secrets.yaml` and fill in your values:

```yaml
wifi_ssid: "your_network_name"
wifi_password: "your_wifi_password"
ota_password: "a_strong_ota_password"
api_encryption_key: "output of: openssl rand -base64 32"
keypad_mac: "B0:E9:FE:AA:BB:CC"
keypad_key_id: "e3"
keypad_key: "00112233445566778899aabbccddeeff"
```

Keep `secrets.yaml` private — the communication key can manage passcodes on your keypad.

### 2. Flash the ESP32

```sh
pip install esphome
esphome run switchbot-keypad-bridge.yaml
```

### 3. Link the keypad

On first boot the ESP32 links the keypad automatically (and retries every minute while unlinked). Watch progress with:

```sh
esphome logs switchbot-keypad-bridge.yaml
```

If linking fails, wake the keypad, keep it within ~2 m, and put it in pairing mode. Once linked, the **Keypad** sensor shows its address and presses arrive in Home Assistant as `Lock`, `Unlock`, and `Doorbell` events.

- Linking replaces any previous lock bound to the keypad.
- To re-link with a fresh session key (stored in NVS), press the **Reset** button in Home Assistant.

## Home Assistant events

`on_unlock` provides two parameters:
- `method` (`std::string`): `"pin"`, `"fingerprint"`, `"nfc"`, `"face"`, `"palm"`, or `"unknown"`
- `index` (`int`): credential slot ID assigned by the SwitchBot app (`0`, `1`, …)

Forward them to Home Assistant to automate per user:

```yaml
switchbot_keypad_bridge:
  on_unlock:
    - homeassistant.event:
        event: esphome.switchbot_keypad_unlock
        data:
          method: !lambda 'return method;'
          index: !lambda 'return to_string(index);'
  on_doorbell:
    - homeassistant.event:
        event: esphome.switchbot_keypad_doorbell
```

> On Keypad Vision, the doorbell button is enabled automatically during linking.

## Face and palm rearming (Keypad Vision)

Keypad Vision's passive face/palm scanner waits until the lock reports `LOCKED` again after an unlock. By default the bridge reports `LOCKED` after `20s` (`rearm_after`).

To rearm only when your actual door or lock closes, set `rearm_after: 0s` and call `switchbot_keypad_bridge.rearm` from a Home Assistant automation (or local ESPHome trigger):

```yaml
switchbot_keypad_bridge:
  id: keypad_bridge
  rearm_after: 0s

button:
  - platform: template
    name: "Rearm keypad"
    on_press:
      - switchbot_keypad_bridge.rearm: keypad_bridge
```

## Configuration reference

| Option | Type | Required | Default | Description |
|---|---|---|---|---|
| `keypad_mac` | string | yes | — | Keypad BLE address (`B0:E9:FE:AA:BB:CC`) |
| `keypad_key_id` | string | yes | — | 1-byte communication key ID in hex (e.g. `e3`) |
| `keypad_key` | string | yes | — | 16-byte communication key (32 hex chars) |
| `keypad_action` | event | no | — | ESPHome event entity (`Lock`, `Unlock`, `Doorbell`) |
| `keypad` | text_sensor | no | — | Linked keypad address or `Unlinked` |
| `keypad_battery_level` | sensor | no | — | Keypad battery percentage from BLE adverts |
| `battery_scan_interval` | time | no | `15min` | How often to scan for the keypad battery advert |
| `rearm_after` | time | no | `20s` | Delay before reporting `LOCKED` again (`0s` disables) |
| `iv_expire_after` | time | no | `5s` | Discard session IV after disconnect (`0s` keeps it) |
| `allow_legacy_ctr` | bool | no | `false` | **Insecure.** Accept keypads that only offer unauthenticated AES-128-CTR |
| `reset_button` | button | no | — | Rotates the session key and re-links the keypad |
| `on_lock` | automation | no | — | Runs on `Lock` |
| `on_unlock` | automation | no | — | Runs on `Unlock` (`method`, `index`) |
| `on_doorbell` | automation | no | — | Runs on `Doorbell` (Vision family) |

## Security

- **AES-128-GCM by default:** Every command is encrypted with a 12-byte IV (`mode = 0x01`) that increments by `+1` big-endian after each accepted command, preventing ciphertext bit-flipping and frame replay.
- **16-bit wire tag limit:** SwitchBot's 4-byte header only carries the first 2 bytes of the GCM tag, and Keypad Vision refuses BLE link-layer pairing (`Pairing not supported`). To stop tag brute-forcing, any tag mismatch immediately wipes all live IVs, disconnects the peer, and enforces exponential backoff (`2s` to `60s`).
- **Legacy AES-CTR (`allow_legacy_ctr: true`):** For keypads that have not received the CVE-2026-8374 firmware. GCM is still used whenever the keypad offers it; CTR is used only when the keypad offers nothing else while linking. The negotiated cipher is stored in NVS and cleared by Reset. CTR has no authentication, so anyone in Bluetooth range can forge a previously unseen lock/unlock command. The bridge only deduplicates repeated lock/unlock actions within a session and logs warnings while CTR is active. Treat it as a stopgap and remove the option after updating the keypad.
- **Session controls:** Only the paired keypad's MAC is admitted (one connection at a time), IVs expire after disconnect (`iv_expire_after`), wrong-slot IV requests are ignored, and unsupported commands/methods are dropped.
- **Threat model:** Keep `api.encryption.key` enabled and treat the 16-bit tag and lack of BLE bonding as known protocol limits when controlling physical access.

## Tests

```sh
sh tests/run_lock_session_tests.sh
sh tests/run_keypad_state_tests.sh
```
