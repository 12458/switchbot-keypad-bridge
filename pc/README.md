# skbridge — PC bridge for the SwitchBot Keypad (POC)

A Linux/BlueZ machine that impersonates a SwitchBot Lock, so a genuine SwitchBot
Keypad links to it and every unlock/lock/doorbell is printed to the terminal.
It is a Python port of the ESPHome component in the repo root, with `opensb-core`
(`~/opensb`) providing the BLE-central side used for pairing.

**Status:** proof of concept, verified on a Keypad Vision with a laptop Bluetooth
controller. Prints events only: no lock relay, no Home Assistant/MQTT, no cloud.

```
Keypad ──BLE──▶ BlueZ GATT server (peripheral.py)
                  └─ LockSession (session.py): IV handshake, AES-128-GCM, nonce progression
                       └─ decode (protocol.py) ─▶ print + canned lock reply (state.py)
```

## Quick start

```bash
cd pc
uv sync

# 1. Give the adapter a SwitchBot address (see "Findings" – required for Vision)
sudo btmgmt --index 0 power off
sudo btmgmt --index 0 public-addr B0:E9:FE:<last 3 bytes of your current address>
btmgmt info | head -3                    # confirm the new address

# 2. Put the keypad in pairing mode, then link it
uv run skbridge pair                     # uses ~/.config/opensb/keypad.json

# 3. Run
uv run skbridge run                      # -v for the session debug log
```

Example output:

```
[18:15:36] device connected
[18:15:36] UNLOCK method=fingerprint index=4
[18:15:52] LOCK
```

`pair` needs the keypad's own communication key, in opensb's format
(`~/.config/opensb/keypad.json`, override with `--key-file`):

```json
{"mac": "AA:BB:CC:DD:EE:FF", "key_id": "e3", "encryption_key": "<32 hex chars>"}
```

## What `pair` does

1. Reads the key file and scans for the keypad's advertisement to detect its
   family (Original/Touch → slot `0x88`, Vision → slot `0xC6`).
2. Opens an encrypted session using the keypad's own key.
3. Writes a fresh random 16-byte **shared key** into the keypad's lock slot (two
   8-byte halves) and writes the adapter's **BLE address** as the keypad's lock target.
4. Sends the finalize commands the official app sends; on Vision it also enables
   the doorbell button.
5. Saves shared key, keypad MAC, family and bridge MAC to
   `~/.config/skbridge/state.json` (mode 0600).

Side effects: any previous lock link (real lock or ESP32 bridge) is replaced; the
cloud key and the SwitchBot app's management of the keypad are untouched.

## Findings

- **The adapter address must start with `B0:E9:FE`.** Keypad Vision only connects
  to devices in SwitchBot's OUI range. `0xB0` has top bits `10`, so it cannot be a
  BLE static-random address; it must be the *public* address. `btmgmt public-addr`
  works when the controller lists `public-address` under supported configuration
  options (it did on this laptop). The change is not persistent (lost on
  reboot/adapter reset) and needs root. `Invalid Index` errors right after the
  command are harmless: the kernel re-registers the controller.
- **Re-pair after any address change.** The keypad stores the bridge's address at
  pairing time.
- **No cloud login is needed for the keypad** if you already have its communication
  key (opensb key file). The ESP32 wizard fetches it from SwitchBot's API instead.
- **Protocol (identical to the ESP32 firmware):**
  - GATT service `cba20d00-224d-11e6-9fb8-0002a5d5c51b`; keypad writes to
    `cba20002-…`, bridge notifies on `cba20003-…`.
  - Advertised as `WoLock`, manufacturer data company `0x0927`, payload
    `00 10 A5 B8 00 00 00`.
  - Session (AES-128-GCM only; the ESP32 bridge's optional `allow_legacy_ctr` is not available here): keypad sends
    `57 00 00 00 0F 21 03 <slot>`; bridge replies
    `01 00 01 00 <12-byte IV> 00 00 00 00`; frames are
    `57 <slot> tag[0] tag[1] AES-128-GCM(body)`, with the 12-byte IV
    incremented big-endian by `+1` after each accepted command.
  - Unlock body `0F 4E 01 03 <method> 80 <index>`; methods: PIN `04`, NFC `08`,
    fingerprint `0C`, face `18`, palm `20`. Lock is `0F 4E 01 03 00 00 00 00`.
    State poll `0F 4F 81 xx`, doorbell `01 03`.
  - The bridge answers lock/unlock/poll with canned payloads; the poll reply carries
    `0x81` (locked) or `0x91` (unlocked), which gates Vision face/palm rearming
    (reported unlocked for 20 s after an unlock).
  - Vision rotates its IV mid-session; `session.py` keeps the ESP32's
    active/pending/retired IV hand-off so a late Lock/Unlock is not lost.
- **Credential index:** raw byte `< 0x0A` is used as-is (Vision); `≥ 0x0A` is
  treated as Original's `0x0A`-biased index. Observed so far: fingerprint → `4`.
- **Pairing success is not verified.** Most pairing steps tolerate a missing reply
  (as the ESP32 does), so a clean exit proves only that the writes went out;
  `run` is the real test.
- **Quirks seen in a live run:** rapid connect/disconnect pairs and a repeated
  connect before an unlock are normal keypad behaviour.
- **BLE bonding does not work with Keypad Vision (tested).** With
  `skbridge run --require-bonding` (encrypted characteristics plus a Just Works
  pairing agent), a packet capture shows the keypad discovering services, trying
  to write the notify descriptor and the IV request, getting ATT
  `Insufficient Encryption (0x0f)` for both, and disconnecting about 2.5 s later.
  It sends **no SMP traffic of its own**: it never starts pairing or encryption.
  Asking it to pair from the bridge side does not help either:
  `--initiate-pairing` (which makes the kernel send an SMP Security Request) is
  answered with `Pairing Failed: Pairing not supported (0x05)`. The keypad
  explicitly refuses BLE pairing, so the link cannot be encrypted at the
  Bluetooth layer and the AES-128-GCM frames (with 2-byte truncated tags) remain
  the only protection. Both flags stay for trying other keypad models; they are
  off by default and break a Vision keypad if enabled.
- **bleak 3.x:** `find_device_by_address` no longer supports `return_adv`;
  pairing uses a `BleakScanner` detection callback instead.

## Security limits

Inherited from the ESP32 bridge: SwitchBot's post-CVE-2026-8374 AES-128-GCM
protocol (required here; AES-CTR fallback is removed) authenticates commands and
increments a 12-byte IV per command, preventing bit-flipping and replay.
However, the wire header truncates the GCM tag to 2 bytes (16 bits) and a Keypad
Vision refuses BLE pairing (see Findings). `state.json` holds the shared key;
keep it private.

## Hardening (PC bridge)

Because the keypad cannot bond (see Findings) and SwitchBot's GCM wire tag is
truncated to 16 bits, the bridge narrows what an attacker in radio range can do:

- **Constant-time tag verification + disconnect/backoff:** any GCM tag mismatch
  immediately wipes all live IVs, disconnects the peer, and rejects reconnects
  under exponential backoff (2 s → 60 s).

- **Address allow-list:** only the paired keypad's address (`keypad_mac` in
  `state.json`) is admitted; other devices are disconnected. A determined attacker
  can spoof an address, so this stops casual attempts only.
  `--allow-any-device` turns it off.
- **One connection at a time:** a second connection is refused, and writes from
  anything but the admitted connection are dropped.
- **IV expires after disconnect:** the session IV is discarded 5 s after the keypad
  disconnects (`--iv-grace`, negative keeps it). Previously it stayed valid until the
  next IV request, which would let a sniffed frame be bit-flipped and replayed for
  minutes. If a keypad ever reconnects mid-session without a new IV, its first
  command would be dropped; capture a weak-signal reconnect to check.
- **Wrong-slot IV requests are ignored** instead of resetting the session.

These reduce the window but do not make a forged unlock impossible: do not let an
unlock event alone open anything important.

## Not done

Physical-lock relay, Home Assistant/MQTT publishing, persistent MAC spoofing
(`skbridge spoof-mac`), systemd service, unit tests beyond a single session
round-trip, and observed events for face/palm/PIN/NFC/doorbell.

## Layout

| File | Role |
|---|---|
| `protocol.py` | frame decoding, UUIDs, canned replies (port of `lock_protocol.cpp`) |
| `session.py` | IV handshake, AES-128-GCM, nonce progression & hand-off logic (port of `lock_session.cpp`) |
| `state.py` | emulated lock state and replies |
| `peripheral.py` | BlueZ GATT server + advertisement via `dbus-fast` |
| `pair.py` | keypad linking via `opensb-core` (port of `keypad_pairer.cpp`) |
| `cli.py` | `skbridge pair` / `skbridge run` |
