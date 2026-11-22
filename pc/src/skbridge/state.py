"""Emulated lock state and the canned replies. Port of keypad_state.h + response logic."""

import time

from .protocol import (
    RESPONSE_LOCK,
    RESPONSE_UNLOCK,
    STATE_PAYLOAD_TAIL,
    CommandType,
    DecodedCommand,
)

LOCKED, UNLOCKED = 0x81, 0x91


class KeypadState:
    """Reports UNLOCKED until `rearm_after` passes, so Vision face/palm scans rearm."""

    def __init__(self, rearm_after: float = 20.0):
        self.rearm_after, self.state, self._at = rearm_after, LOCKED, 0.0

    def lock(self):
        self.state = LOCKED

    def unlock(self):
        self.state, self._at = UNLOCKED, time.monotonic()

    def poll(self) -> int:
        if (self.state == UNLOCKED and self.rearm_after
                and time.monotonic() - self._at >= self.rearm_after):
            self.state = LOCKED
        return self.state


def respond(cmd: DecodedCommand, state: KeypadState) -> bytes:
    """Plaintext reply for a decoded command (updates the emulated lock state)."""
    if cmd.type is CommandType.LOCK:
        state.lock()
        return RESPONSE_LOCK
    if cmd.type is CommandType.UNLOCK:
        state.unlock()
        return RESPONSE_UNLOCK
    if cmd.type is CommandType.STATE_POLL:
        return bytes([state.poll()]) + STATE_PAYLOAD_TAIL
    return b""  # doorbell: header-only ack (empty ciphertext)
