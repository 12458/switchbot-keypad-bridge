"""Link a keypad to this bridge using its communication key (opensb key file).

Port of keypad_pairer.cpp: open a session with the keypad's own key, then write
our shared key into its lock slot and point its lock target at our BLE address.
"""

import asyncio
import json
import os
from pathlib import Path

from bleak import BleakScanner
from opensb.ble import CommunicationKey, OpenSBError, Session
from opensb.ble.transport import BleakTransport

from .protocol import SLOT_ORIGINAL, SLOT_VISION

STATE = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "skbridge" / "state.json"
_FD3D = "0000fd3d-0000-1000-8000-00805f9b34fb"
_0D00 = "00000d00-0000-1000-8000-00805f9b34fb"


def load_state() -> dict:
    return json.loads(STATE.read_text())


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state))
    STATE.chmod(0o600)


def identify_family(sd: bytes) -> str | None:
    """'original' / 'vision' from the 0xFD3D service data, or None if not a keypad."""
    if not sd:
        return None
    if sd[0] & 0x7F == 0x79:
        return "original"
    if len(sd) > 5:
        for w in (sd[-4:], sd[-5:-1]):
            if w[0] in (0, 1) and tuple(w[1:]) in ((0x11, 0x03, 0x78), (0x11, 0x51, 0x98)):
                return "vision"
    return None


async def detect_family(mac: str, timeout: float = 10.0) -> str:
    seen: asyncio.Future = asyncio.get_running_loop().create_future()

    def on_adv(device, adv) -> None:
        if device.address.upper() == mac.upper() and not seen.done():
            seen.set_result(adv)

    async with BleakScanner(on_adv):
        try:
            adv = await asyncio.wait_for(seen, timeout)
        except TimeoutError:
            raise OpenSBError("keypad not seen over BLE; wake it and keep it close") from None
    sd = adv.service_data.get(_FD3D) or adv.service_data.get(_0D00) or b""
    fam = identify_family(bytes(sd))
    if fam is None:
        raise OpenSBError(f"{mac} does not advertise like a SwitchBot keypad: {dict(adv.service_data)}")
    return fam


async def pair(key_file: str, bridge_mac: str) -> dict:
    key = CommunicationKey.model_validate(json.loads(Path(key_file).read_text()))
    family = await detect_family(key.mac)
    slot, nonce = (SLOT_VISION, 0x80) if family == "vision" else (SLOT_ORIGINAL, 0x69)
    shared = os.urandom(16)
    print(f"keypad {key.mac} family={family}; writing shared key to slot 0x{slot:02X}")

    async def send(s: Session, body: bytes, strict: bool = False) -> None:
        try:
            await s.send(b"\x57" + body)
        except OpenSBError:
            if strict:
                raise  # silent keypad on a critical step

    transport = BleakTransport(key.mac, request_timeout=1.5)
    await transport.connect()
    try:
        s = Session(transport, key)
        await s.handshake()
        if family == "vision":
            await send(s, bytes([0x0F, 0x53, 0x01, 0x07]))  # enter pairing
            await send(s, bytes([0x0F, 0x53, 0x07, 0x03]))  # capabilities probe
        else:
            await send(s, bytes([0x0F, 0x52, 0x01, 0x07, 0x00]))
        await send(s, bytes([0x06, 0x03]))
        await send(s, bytes([0x0F, 0x20, 0x03, slot, nonce]))
        await send(s, bytes([0x0F, 0x20, 0x04, slot, 0x00]) + shared[:8])
        await send(s, bytes([0x0F, 0x20, 0x04, slot, 0x01]) + shared[8:])
        await send(s, bytes([0x06, 0x01, slot]) + bytes.fromhex(bridge_mac.replace(":", "")))
        tail = ([0x04, 0x04, 0x01, 0x05, 0x08, 0x09] if family == "vision"
                else [0x00, 0x08, 0x09, 0x04, 0x05, 0x07])
        await send(s, bytes([0x0F, 0x52, 0x02, 0x02, 0x10, 0xFF, 0x05, 0x06] + tail))
        await send(s, bytes([0x0F, 0x53, 0x01, 0x06]))
        if family == "vision":  # enable doorbell button
            await send(s, bytes([0x0F, 0x52, 0x01, 0x09, 0x02, 0x01, 0x01]))
    finally:
        await transport.disconnect()

    state = {"shared_key": shared.hex(), "keypad_mac": key.mac, "family": family,
             "bridge_mac": bridge_mac}
    save_state(state)
    return state
