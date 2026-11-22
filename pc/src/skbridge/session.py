"""Encrypted-session state machine for the emulated lock. Port of lock_session.cpp.

CTR is unauthenticated: this layer deduplicates actions per IV but cannot stop a
forged, previously unseen action (same limit as the ESP firmware).
"""

import copy
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .protocol import (
    SLOT_VISION,
    CommandType,
    DecodedCommand,
    UnlockMethod,
    decode_lock_command,
    is_supported_method,
)

log = logging.getLogger("skbridge.session")

MAGIC = 0x57
HEADER_LEN = 4
MAX_PAYLOAD = 32
IV_LEN = 16


class Action(Enum):
    NONE = 0
    SEND_IV = 1
    COMMAND = 2


@dataclass(frozen=True)
class FrameHeader:
    key_id: int
    seq_a: int
    seq_b: int


@dataclass
class _Ctx:
    iv: bytes = b""
    unlock_history: set = field(default_factory=set)  # (method, wire_index)
    lock_seen: bool = False
    late_action_allowed: bool = False
    handoff_poll_seen: bool = False
    valid: bool = False


def _xcrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c.update(data) + c.finalize()


class LockSession:
    def __init__(self, key: bytes, rng: Callable[[int], bytes] = os.urandom,
                 expected_slot: int | None = None) -> None:
        self.key = key
        self._rng = rng
        # When set, IV requests for any other slot are ignored instead of being
        # treated as a session reset (an unauthenticated way to disrupt the keypad).
        self.expected_slot = expected_slot
        self.slot_id = expected_slot or 0
        self.active = _Ctx()
        self.pending = _Ctx()
        self.retired = _Ctx()
        self.iv_response = bytes([1, 0, 0, 0]) + bytes(IV_LEN)
        self._response_iv: bytes | None = None
        self.header = FrameHeader(0, 0, 0)
        self.command = DecodedCommand()
        self.plaintext = b""

    # -- lifecycle ---------------------------------------------------------
    def set_key(self, key: bytes) -> None:
        self.key = key

    def reset(self) -> None:
        self.active, self.pending, self.retired = _Ctx(), _Ctx(), _Ctx()
        self.reset_transport()

    def reset_transport(self) -> None:
        self._clear_transient()
        self.retired = _Ctx()
        self.active.late_action_allowed = False
        self.active.handoff_poll_seen = False

    def forget_slot(self) -> None:
        self.slot_id = 0

    def _clear_transient(self) -> None:
        self.plaintext = b""
        self.header = FrameHeader(0, 0, 0)
        self.command = DecodedCommand()
        self._response_iv = None

    # -- receive -----------------------------------------------------------
    def process_frame(self, frame: bytes) -> Action:
        self._clear_transient()

        if self._is_iv_request(frame):
            requested = frame[7]
            if self.expected_slot is not None and requested != self.expected_slot:
                log.warning("Ignoring IV request for unexpected slot 0x%02X", requested)
                return Action.NONE
            if requested != self.slot_id:
                log.info("Token slot: 0x%02X", requested)
                self.active, self.pending, self.retired = _Ctx(), _Ctx(), _Ctx()
                self.slot_id = requested
            self._ensure_pending_iv()
            return Action.SEND_IV

        if len(frame) <= HEADER_LEN or frame[0] != MAGIC:
            return Action.NONE

        self.header = FrameHeader(frame[1], frame[2], frame[3])
        if self.header.key_id != self.slot_id:
            log.debug("Ignoring frame with unexpected key_id=0x%02X", self.header.key_id)
            return Action.NONE

        if not self.active.valid and not self.pending.valid:
            log.warning("Dropping encrypted frame: no IV negotiated")
            return Action.NONE

        uses_pending = self._seq_matches(self.pending)
        uses_active = self._seq_matches(self.active)
        uses_retired = self._seq_matches(self.retired)
        if not (uses_pending or uses_active or uses_retired):
            log.warning("Dropping frame: seq mismatch (cross-session replay?)")
            return Action.NONE

        if uses_active and self.retired.valid:
            self.retired = _Ctx()
        ctx = self.pending if uses_pending else self.active if uses_active else self.retired

        ct = frame[HEADER_LEN:]
        if len(ct) > MAX_PAYLOAD:
            log.warning("Dropping frame with invalid payload length: %d", len(ct))
            if uses_retired:
                self.retired = _Ctx()
            return Action.NONE

        plaintext = _xcrypt(self.key, ctx.iv, ct)
        log.debug("RX %s", plaintext.hex(" "))
        self.command = decode_lock_command(plaintext)
        cmd = self.command

        uses_predecessor = uses_retired or (uses_active and self.pending.valid)
        is_late_action = (
            cmd.type == CommandType.UNLOCK and is_supported_method(cmd.method)
        ) or cmd.type == CommandType.LOCK

        if (
            uses_active
            and self.pending.valid
            and cmd.type == CommandType.STATE_POLL
            and ctx.late_action_allowed
        ):
            if ctx.handoff_poll_seen:
                ctx.late_action_allowed = False
            else:
                ctx.handoff_poll_seen = True

        if uses_predecessor and cmd.type != CommandType.STATE_POLL:
            accept = is_late_action and ctx.late_action_allowed
            ctx.late_action_allowed = False
            if not accept:
                log.warning("Dropping non-poll frame under superseded IV")
                self.command = DecodedCommand()
                if uses_retired:
                    self.retired = _Ctx()
                return Action.NONE

        if cmd.type == CommandType.UNKNOWN:
            log.warning("Dropping unsupported keypad command")
            if uses_pending:
                self.active.late_action_allowed = False
                self.active.handoff_poll_seen = False
            if uses_retired:
                self.retired = _Ctx()
            return Action.NONE

        if cmd.type in (CommandType.LOCK, CommandType.UNLOCK):
            if self._is_replayed(ctx, cmd):
                log.warning("Dropping repeated action within session")
                self.command = DecodedCommand()
                if uses_retired:
                    self.retired = _Ctx()
                return Action.NONE
            self._record(ctx, cmd)
            if uses_predecessor:
                ctx.late_action_allowed = False
                log.info("Accepted one late action under predecessor IV")

        self.plaintext = plaintext
        self._response_iv = ctx.iv

        if uses_pending:
            retain = (
                cmd.type == CommandType.STATE_POLL
                and self.active.valid
                and self.active.late_action_allowed
            )
            self.retired = copy.deepcopy(self.active) if retain else _Ctx()
            self.active = self.pending
            self.active.late_action_allowed = False
            self.active.handoff_poll_seen = False
            self.pending = _Ctx()
        elif uses_retired:
            self.retired = _Ctx()
        return Action.COMMAND

    # -- transmit ----------------------------------------------------------
    def encrypt_response(self, header: FrameHeader, plaintext: bytes) -> bytes | None:
        if len(plaintext) > MAX_PAYLOAD:
            log.error("Response payload too large (%d)", len(plaintext))
            return None
        iv = self._response_iv
        if iv is None or header.seq_a != iv[0] or header.seq_b != iv[1]:
            log.error("Cannot encrypt response: no matching RX IV context")
            return None
        head = bytes([0x01, header.key_id, header.seq_a, header.seq_b])
        return head + _xcrypt(self.key, iv, plaintext)

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _is_iv_request(frame: bytes) -> bool:
        return len(frame) >= 8 and frame[:7] == bytes([MAGIC, 0, 0, 0, 0x0F, 0x21, 0x03])

    def _seq_matches(self, ctx: _Ctx) -> bool:
        return ctx.valid and self.header.seq_a == ctx.iv[0] and self.header.seq_b == ctx.iv[1]

    def _ensure_pending_iv(self) -> None:
        if self.pending.valid:
            self.iv_response = self.iv_response[:4] + self.pending.iv
            return
        self.retired = _Ctx()
        if self.active.valid and self.slot_id == SLOT_VISION:
            self.active.late_action_allowed = True
            self.active.handoff_poll_seen = False
        elif self.active.valid:
            self.active.late_action_allowed = False
            self.active.handoff_poll_seen = False

        iv = self._rng(IV_LEN)
        retries = 0
        while self.active.valid and iv[:2] == self.active.iv[:2] and retries < 4:
            iv = self._rng(IV_LEN)
            retries += 1
        if self.active.valid and iv[:2] == self.active.iv[:2]:
            iv = iv[:1] + bytes([iv[1] ^ 0x01]) + iv[2:]
        self.pending = _Ctx(iv=iv, valid=True)
        self.iv_response = self.iv_response[:4] + iv

    @staticmethod
    def _is_replayed(ctx: _Ctx, cmd: DecodedCommand) -> bool:
        if cmd.type == CommandType.LOCK:
            return ctx.lock_seen
        return (int(cmd.method), cmd.credential_wire_index) in ctx.unlock_history

    @staticmethod
    def _record(ctx: _Ctx, cmd: DecodedCommand) -> None:
        if cmd.type == CommandType.LOCK:
            ctx.lock_seen = True
        else:
            ctx.unlock_history.add((int(cmd.method), cmd.credential_wire_index))


__all__ = ["Action", "FrameHeader", "LockSession", "UnlockMethod"]
