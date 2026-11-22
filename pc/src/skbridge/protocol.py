"""Decoding of decrypted keypad frames. Port of lock_protocol.cpp."""

from dataclasses import dataclass
from enum import Enum, IntEnum

GATT_SERVICE = "cba20d00-224d-11e6-9fb8-0002a5d5c51b"
GATT_RX = "cba20002-224d-11e6-9fb8-0002a5d5c51b"  # keypad writes here
GATT_TX = "cba20003-224d-11e6-9fb8-0002a5d5c51b"  # we notify here

SLOT_ORIGINAL = 0x88
SLOT_VISION = 0xC6

# Manufacturer data of the genuine lock: company id 0x0927 (bytes 27 09), payload below.
ADV_COMPANY_ID = 0x0927
ADV_PAYLOAD = bytes([0x00, 0x10, 0xA5, 0xB8, 0x00, 0x00, 0x00])
ADV_NAME = "WoLock"
SWITCHBOT_OUI = bytes([0xB0, 0xE9, 0xFE])

RESPONSE_LOCK = bytes([0x90, 0x0A, 0x7F, 0x7F, 0x00])
RESPONSE_UNLOCK = bytes([0x98, 0x08, 0x7F, 0x7F, 0x00])
STATE_PAYLOAD_TAIL = bytes([0x08, 0x08, 0x41, 0x00, 0x00, 0x00, 0x00, 0x80, 0xF2, 0xFB, 0x00, 0x00, 0x00])

_FRAME_LOCK = bytes([0x0F, 0x4E, 0x01, 0x03, 0, 0, 0, 0])
_FRAME_ACTION = bytes([0x0F, 0x4E, 0x01, 0x03])
_FRAME_POLL_PREFIX = bytes([0x0F, 0x4F, 0x81])
_FRAME_DOORBELL = bytes([0x01, 0x03])
_UNLOCK_MARKER = 0x80
_UNLOCK_INDEX_BASE = 0x0A


class UnlockMethod(IntEnum):
    UNKNOWN = 0x00
    PIN = 0x04
    NFC = 0x08
    FINGERPRINT = 0x0C
    FACE = 0x18
    PALM = 0x20

    @property
    def label(self) -> str:
        return self.name.lower()


# Dense index of the supported methods (the replay-history allowlist).
SUPPORTED_METHODS = (
    UnlockMethod.PIN,
    UnlockMethod.NFC,
    UnlockMethod.FINGERPRINT,
    UnlockMethod.FACE,
    UnlockMethod.PALM,
)


def is_supported_method(value: int) -> bool:
    return value in {int(m) for m in SUPPORTED_METHODS}


class CommandType(Enum):
    UNKNOWN = 0
    LOCK = 1
    UNLOCK = 2
    STATE_POLL = 3
    DOORBELL = 4


@dataclass(frozen=True)
class DecodedCommand:
    type: CommandType = CommandType.UNKNOWN
    method: UnlockMethod = UnlockMethod.UNKNOWN
    credential_index: int = -1
    credential_wire_index: int = 0


def decode_lock_command(plaintext: bytes) -> DecodedCommand:
    if plaintext == _FRAME_LOCK:
        return DecodedCommand(CommandType.LOCK)
    if len(plaintext) == 4 and plaintext[:3] == _FRAME_POLL_PREFIX:
        return DecodedCommand(CommandType.STATE_POLL)
    if plaintext == _FRAME_DOORBELL:
        return DecodedCommand(CommandType.DOORBELL)
    if (
        len(plaintext) >= 8
        and plaintext[:4] == _FRAME_ACTION
        and plaintext[5] == _UNLOCK_MARKER
    ):
        if not is_supported_method(plaintext[4]):
            return DecodedCommand()
        idx = plaintext[6]
        # Original keypad biases the index by 0x0A; Vision sends it raw.
        index = idx - _UNLOCK_INDEX_BASE if idx >= _UNLOCK_INDEX_BASE else idx
        return DecodedCommand(CommandType.UNLOCK, UnlockMethod(plaintext[4]), index, idx)
    return DecodedCommand()
