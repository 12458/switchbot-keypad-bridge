<div align="center">

# 🔐 SwitchBot Keypad Bridge

**Use a SwitchBot Keypad locally, with no SwitchBot Lock and no cloud.**

An ESP32 that impersonates a SwitchBot Lock over Bluetooth LE. A genuine keypad
links to it, and every PIN, fingerprint, NFC tag and face unlock becomes a
Home Assistant event. The keypad still thinks it is talking to a lock; the lock
is virtual.

[![ESPHome](https://img.shields.io/badge/ESPHome-external__component-1d97d4?logo=esphome&logoColor=white)](https://esphome.io/)
[![ESP32](https://img.shields.io/badge/ESP32-ESP--IDF%20%2B%20NimBLE-e7352c?logo=espressif&logoColor=white)](https://www.espressif.com/)
[![Home Assistant](https://img.shields.io/badge/Home%20Assistant-events%20%26%20triggers-03a9f4?logo=homeassistant&logoColor=white)](https://www.home-assistant.io/)
[![Buy Me A Coffee](https://img.shields.io/badge/support-buy%20me%20a%20coffee-FFDD00?logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/pierluigizagaria)

</div>

---

## ✨ Highlights

- 🔓 **No SwitchBot Lock required** — repurpose a keypad as a standalone, fully
  local door/access controller.
- 📟 **Every SwitchBot keypad works** — Keypad, Keypad Touch, Keypad Vision and
  Vision Pro: that's the whole lineup. Touch and Vision are tested on real
  hardware; the other two speak the exact same protocols.
- 🔑 **Links itself** — put the keypad's communication key in `secrets.yaml`
  and the ESP32 links the keypad on first boot. No sign-in page, no password
  on the device.
- 👤 **Knows who unlocked** — every unlock carries the method (`pin` /
  `fingerprint` / `nfc` / `face` / `palm`) and the credential slot, so you can act per user.
- 🔔 **Doorbell, no lock needed** — on Keypad Vision the doorbell button is
  enabled automatically during setup (the app normally hides it until a lock
  is bound) and each press fires its own Home Assistant event.
- 🔋 **Battery monitoring** — keypad battery level, exposed as a diagnostic sensor.
- 🔐 **Session key stays off YAML** — the bridge's own session key is generated
  on the ESP32 and stored in NVS. Only the keypad's communication key lives in
  your (gitignored) `secrets.yaml`.
- 🏠 **100% local** — no cloud calls at all. Day-to-day operation is pure BLE +
  ESPHome.

## 🧠 How it works

A SwitchBot Keypad is not a dumb button matrix: it encrypts every command with
AES-CTR and only talks to a device that advertises like a SwitchBot Lock,
answers the lock GATT protocol, **and** carries a `B0:E9:FE` SwitchBot MAC.
The bridge plays that part end to end:

```mermaid
sequenceDiagram
    participant K as 🔢 SwitchBot Keypad
    participant B as 📡 ESP32 Bridge
    participant HA as 🏠 Home Assistant

    Note over B: advertises as a SwitchBot Lock<br/>(spoofed B0:E9:FE MAC)
    K->>B: encrypted unlock frame (AES-CTR)
    B->>B: decrypt → method + credential slot
    B-->>K: encrypted lock-style ACK
    B->>HA: event: Unlock (fingerprint, slot 0)
    HA->>HA: your automation runs 🎉
```

**Setup** needs the keypad's *communication key*, which SwitchBot generates for
your account (it is not in the app and cannot be read from the keypad). You
supply it once, through `secrets.yaml`. On first boot the ESP32 uses it to
re-encrypt the pairing handshake and injects a fresh AES-128 session key it
generated itself. From that moment the keypad talks only to the bridge, locally.

Curious about the details — MAC spoofing, NimBLE, key rotation? See
[Under the hood](#-under-the-hood).

## 🚀 Quick start

**You need:** an ESP32, a SwitchBot Keypad, and the keypad's communication key.

### 1. Get the keypad's key

The key is issued by SwitchBot for your account. The
[`pySwitchbot`](https://github.com/sblibs/pySwitchbot) library has a working
auth flow, and the `opensb` tool stores it as
`~/.config/opensb/keypad.json` (`mac`, `key_id`, `encryption_key`). Treat it
like the keypad's passcodes: it can read every code stored in the keypad.

### 2. Create `secrets.yaml`

Copy `secrets.example.yaml` to `secrets.yaml` and fill in your details:

```yaml
wifi_ssid: "your_network_name"
wifi_password: "your_wifi_password"
ota_password: "a_strong_ota_password"
api_encryption_key: "output of: openssl rand -base64 32"
keypad_mac: "B0:E9:FE:AA:BB:CC"
keypad_key_id: "e3"
keypad_key: "00112233445566778899aabbccddeeff"
```

`secrets.yaml` is gitignored. The key is compiled into your firmware image, so
keep the build machine and the flashed device private.

### 3. Flash the ESP32

```bash
pip install esphome
esphome run switchbot-keypad-bridge.yaml
```

### 4. Link the keypad

On first boot the bridge links the keypad automatically, a few seconds after
start. Watch the log:

```bash
esphome logs switchbot-keypad-bridge.yaml
```

If linking fails (`Keypad link failed … retrying`), wake the keypad, keep it
within ~2 m, and put it in pairing mode; the bridge retries every minute. When
it succeeds the **Keypad** sensor shows the keypad's address and key presses
arrive in Home Assistant as `Lock` / `Unlock` / `Doorbell` events.

> **Re-linking** — press the **Reset** button in Home Assistant. The device
> forgets the current keypad, rotates its session key and links the keypad
> again from the secrets, with no reboot.

> **Linking replaces the keypad's existing lock target.** A keypad bound to a
> real SwitchBot Lock stops controlling it until you re-bind it in the
> SwitchBot app.

## 👤 Knowing who unlocked the door

Every `on_unlock` trigger carries two values:

| Parameter | Type | Values |
|---|---|---|
| `method` | `std::string` | `"pin"`, `"fingerprint"`, `"nfc"`, `"face"`, `"palm"`, or `"unknown"` |
| `index` | `int` | Numeric ID of the credential slot |

`index` is the slot the SwitchBot app assigns when you add a credential — first
one gets `0`, the next `1`, and so on. Combined with `method`, it tells you
exactly who is at the door.

The cleanest pattern: forward both values to Home Assistant as a custom event
and build per-user automations there, without recompiling the firmware:

```yaml
switchbot_keypad_bridge:
  on_unlock:
    - homeassistant.event:
        event: esphome.switchbot_keypad_unlock
        data:
          method: !lambda 'return method;'
          index: !lambda 'return to_string(index);'
```

Then in Home Assistant, one automation per credential:

```yaml
alias: Welcome home — owner fingerprint
triggers:
  - trigger: event
    event_type: esphome.switchbot_keypad_unlock
conditions:
  - condition: template
    value_template: >
      {{ trigger.event.data.method == 'fingerprint' and
         trigger.event.data.index == '0' }}
actions:
  - action: notify.mobile_app
    data:
      message: Welcome home!
```

## 🔔 Doorbell (Keypad Vision)

The official app hides the doorbell button until a SwitchBot Lock is bound to
your account, so the bridge enables it automatically at the end of keypad linking.
Each press fires the `on_doorbell` trigger and a `Doorbell` event:

```yaml
switchbot_keypad_bridge:
  on_doorbell:
    - homeassistant.event:
        event: esphome.switchbot_keypad_doorbell
```

> Vision family only — Original / Touch keypads have no doorbell button.

## Face and palm unlock rearming (Keypad Vision)

After an unlock, Keypad Vision's passive face and palm recognition needs to see
`LOCKED` again before it can scan again. The bridge rearms it automatically
after **20 seconds by default**, so subsequent face/palm unlocks can work
without pressing the keypad's Lock button. Configure this delay with
`rearm_after`, or set `rearm_after: 0s` and call
`switchbot_keypad_bridge.rearm` when your actual lock or garage door closes.

This action reports `LOCKED` on the keypad's **next state poll**. It does not
emit a `Lock` event, or trigger `on_lock`. It is not a command to start a scan immediately.

### Automatic rearm delay

`rearm_after` controls when passive face/palm unlock can rearm on Keypad
Vision. The timer runs locally on the ESP32, with no dependency on HA:

```yaml
switchbot_keypad_bridge:
  id: keypad_bridge
  rearm_after: 20s
```

The default is `20s`, even when the option is omitted. Choose a different
duration to customize the delay, or `0s` to disable automatic rearming.
Every accepted unlock, regardless of method (face, palm, PIN, fingerprint,
or NFC), restarts the countdown; its purpose is to make passive face/palm
scanning available again. Explicit rearm or a keypad Lock command cancels it.
The timer survives BLE disconnects, but pairing reset or linking a new keypad
cancels it. Reboots start with the emulated lock in its usual locked state;
pending timers are not persisted. At expiry the bridge changes the state
reported on the next keypad poll, so scanning is not guaranteed to resume
at exactly the configured delay.

The timer does not know whether the door is open or the physical lock has
finished moving. Set `rearm_after: 0s` when rearming must follow confirmed
closure. Using a closure automation with the default timer does not prevent
the timer from rearming while the door is still open.

### Optional button

Uncomment this example to expose a button in Home Assistant. Pressing it
calls the same `switchbot_keypad_bridge.rearm` action:

```yaml
# Optional button to manually rearm face/palm unlock.
# button:
#   - platform: template
#     name: "Rearm keypad"
#     icon: mdi:lock-check
#     on_press:
#       - switchbot_keypad_bridge.rearm: keypad_bridge
```

Local ESPHome automations (including sensor or MQTT callbacks) can also call
`switchbot_keypad_bridge.rearm` directly.

To rearm only when your actual lock reports that it is locked, set
`rearm_after: 0s`, enable the button above, and use a Home Assistant automation:

```yaml
alias: Re-arm SwitchBot keypad when the door locks
triggers:
  - trigger: state
    entity_id: lock.front_door
    to: "locked"
actions:
  - action: button.press
    target:
      entity_id: button.switchbot_keypad_bridge_rearm_keypad
mode: single
```

Replace the example entity IDs with yours. For a garage door, use its confirmed
`closed` state instead. Choose the signal that means your installation is ready
for another unlock; a door contact being closed does not necessarily mean a
deadbolt is locked.

Building on the investigation in
[#14](https://github.com/pierluigizagaria/switchbot-keypad-bridge/issues/14),
the first pull request for locked-state synchronization was
[#29 by Antti](https://github.com/pierluigizagaria/switchbot-keypad-bridge/pull/29),
including documentation and an external-lock automation example, followed by
[#30 by dr-apple](https://github.com/pierluigizagaria/switchbot-keypad-bridge/pull/30).
Both contributions informed this shared action and configurable timer.

## 🔋 Battery sensor

The keypad broadcasts its battery level in its BLE advertisement. Add the sensor
and the bridge picks it up with a short background scan (every 15 minutes by
default):

```yaml
switchbot_keypad_bridge:
  keypad_battery_level:
    name: "Keypad Battery"
  battery_scan_interval: 15min
```

## ⚙️ Configuration reference

| Option | Type | Required | Description |
|---|---|---|---|
| `keypad_mac` | string | **yes** | The keypad's BLE address, e.g. `B0:E9:FE:AA:BB:CC` (use `!secret`). |
| `keypad_key_id` | string | **yes** | One-byte key id of the keypad's communication key, in hex, e.g. `e8` (use `!secret`). |
| `keypad_key` | string | **yes** | The keypad's 16-byte communication key as 32 hex characters (use `!secret`). |
| `keypad_action` | event | no | Standard ESPHome `event` entity for keypad actions. Surfaces in HA as `event.<device>_action` with `Lock` / `Unlock` / `Doorbell` event types. |
| `keypad` | text_sensor | no | Diagnostic text sensor whose state is the linked keypad's address, or `Unlinked` while linking has not succeeded. |
| `keypad_battery_level` | sensor | no | Battery percentage of the linked keypad, read from its BLE advertisement (Diagnostic category). |
| `battery_scan_interval` | time | no | How often the bridge refreshes the keypad battery sensor with a short advertisement scan. Default `15min`. |
| `rearm_after` | time | no | Delay before rearming Keypad Vision's passive face/palm unlock after the latest accepted unlock. Default `20s`; `0s` disables the timer. Does not track actual door/lock state. |
| `iv_expire_after` | time | no | How long the session IV stays valid after the keypad disconnects. Default `5s`; `0s` keeps it until the keypad asks for a new one (the old behaviour). The keypad requests a fresh IV on every connection, so a longer life only widens the window for replaying a sniffed frame. |
| `reset_button` | button | no | Button that forgets the linked keypad, rotates the session key and links the keypad again from the configured credentials (no reboot). |
| `on_lock` | automation | no | Triggered on every `lock` command. |
| `on_unlock` | automation | no | Triggered on every `unlock` command — parameters `(std::string method, int index)`. |
| `on_doorbell` | automation | no | Triggered on every doorbell press (Keypad Vision). No parameters. |

Automation action: `switchbot_keypad_bridge.rearm: <bridge_id>` (or
`switchbot_keypad_bridge.rearm: {id: <bridge_id>}`) reports the emulated lock
as locked and cancels pending automatic rearm. No button entity is required.

## 🔬 Under the hood

- **Model detection over BLE** — linking identifies the keypad model from
  its live advertisement (pySwitchbot-style) and adapts the pairing protocol
  accordingly, so even a future model links fine as long as it speaks one of
  the two protocol families (*Original* or *Vision*).
- **MAC spoofing** — at boot the bridge rewrites its BLE address into
  SwitchBot's OUI (`B0:E9:FE:xx:xx:xx`), preserving the chip-unique last three
  bytes. The Keypad Vision filters scan results on this prefix and would
  otherwise ignore the bridge.
- **NimBLE, not the ESPHome BLE stack** — the component drives NimBLE directly
  (via the `esp-nimble-cpp` managed component) and uses the mbed-TLS PSA Crypto
  API that already ships with ESP-IDF. No extra Python or C++ dependencies —
  but it cannot coexist with ESPHome's own BLE stack (`esp32_ble`,
  `esp32_ble_tracker`, `esp32_improv`, …).
- **Key hygiene** — reset rotates the bridge's session key, so a previously
  linked keypad can no longer command the bridge.

## Security limits

The keypad protocol uses AES-CTR without a message authentication tag. CTR
encryption does not prove who sent a command or detect deliberate changes to
its ciphertext. The bridge does not currently require authenticated BLE
pairing. An attacker able to capture and submit frames under a still-valid IV
can forge a previously unseen command; action deduplication cannot prevent
that. Requiring authenticated BLE would need compatibility testing with the
keypad, and adding a tag only on the bridge would not change the keypad's
protocol. Treat these limits as part of the threat model when using the bridge
to control physical access.

The bridge accepts only supported commands and unlock methods (PIN, NFC,
fingerprint, face and palm). Unsupported frames are dropped. For each IV, it remembers LOCK and every accepted
method/credential-byte pair until that IV is discarded, including across
ordinary BLE reconnects. The history has fixed memory use and never evicts an
earlier action. Changing ignored trailing bytes or the payload length cannot
make a repeated decoded action execute again.

Consequently, a second legitimate identical action in the same IV is also
dropped: the protocol provides no authenticated per-command counter to tell
it apart from a replay. Adopting a new IV permits the action again. State polls
and doorbell presses may repeat. Vision's one-action predecessor hand-off
remains bounded by protocol events and is revoked at a transport boundary.

To narrow what someone in radio range can do, the bridge also:

- admits only the paired keypad's address, and only one connection at a time
  (a determined attacker can spoof an address, so this stops casual attempts);
- drops the session IV `iv_expire_after` (5 s) after the keypad disconnects, so a
  sniffed frame cannot be bit-flipped and replayed long after the keypad is gone;
- ignores IV requests that name a slot other than the paired keypad's, instead
  of treating them as a session reset.

A Keypad Vision refuses BLE pairing outright (it answers a security request with
`Pairing not supported`), so the link cannot be encrypted at the Bluetooth layer.
These measures reduce the window but do not make a forged unlock impossible: do
not let an unlock event alone open anything important.

Host-side regression tests cover the action history, altered payloads,
unsupported commands and IV hand-off boundaries:

```sh
sh tests/run_lock_session_tests.sh
```

## ❓ FAQ

<details>
<summary><b>Where do I get the keypad's communication key?</b></summary>

SwitchBot generates it for your account; it is not in the app and cannot be read
from the keypad itself. `pySwitchbot` has a working auth flow that returns it,
and the `opensb` tool can store it as a JSON file with `mac`, `key_id` and
`encryption_key`, which map directly to `keypad_mac`, `keypad_key_id` and
`keypad_key`. Anyone with this key can read the passcodes stored in your keypad
and re-link it, so keep `secrets.yaml` private.
</details>

<details>
<summary><b>Is anything cloud-dependent?</b></summary>

No. The ESP32 never contacts SwitchBot. Linking, unlock events, the doorbell and
battery readings all run over local BLE, then over the native API between the
ESP32 and Home Assistant.
</details>

<details>
<summary><b>Do I need a SwitchBot Lock?</b></summary>

No. The bridge acts as the lock, publishes Home Assistant events and
acknowledges the keypad locally. It does not control a real SwitchBot Lock.
</details>

<details>
<summary><b>The keypad doesn't link.</b></summary>

Check the log for the reason. The keypad has to be powered, awake and within
~2 m of the ESP32, and `keypad_mac`, `keypad_key_id` and `keypad_key` must match
the keypad in your SwitchBot account. If it is not found, wake it and put it in
pairing mode; the bridge retries every minute.
</details>

<details>
<summary><b>Home Assistant shows a different MAC than the boot log — which is right?</b></summary>

Both. Home Assistant shows the Wi-Fi MAC; the boot log
(`Ready. Advertising on …`) shows the BLE address, which the bridge spoofs
into SwitchBot's `B0:E9:FE` OUI so the keypad will accept it.
</details>

<details>
<summary><b>ESPHome refuses to compile with <code>esp32_ble</code> / <code>esp32_ble_tracker</code> in my config.</b></summary>

That's intentional. The bridge drives NimBLE directly and cannot share the
radio with ESPHome's BLE stack, so config validation fails fast instead of
producing a firmware that breaks at runtime. Remove the conflicting components
(including `esp32_improv`).
</details>

## ☕ Support

If this project saved you the cost of a SwitchBot Lock, made your existing lock
more useful, or just made your day, consider buying me a coffee. It's a great
way to say thanks and keep the work going.

<p align="center">
  <a href="https://buymeacoffee.com/pierluigizagaria">
    <img src="https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20coffee&emoji=&slug=pierluigizagaria&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" alt="Buy Me A Coffee">
  </a>
</p>
