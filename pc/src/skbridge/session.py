"""Encrypted-session state machine for the emulated lock. Port of lock_session.cpp.

Uses SwitchBot's post-CVE-2026-8374 AES-128-GCM protocol exclusively (no CTR
fallback): 12-byte big-endian incrementing IVs and 2-byte truncated GCM tags
verified in constant time. Any tag mismatch immediately wipes all live IVs and
returns Action.AUTH_FAILED so the caller can disconnect and apply backoff.
"""

import copy
import hmac
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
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
GCM_IV_LEN = 12
GCM_MODE_BYTE = 0x01
MAX_COMMANDS_PER_IV = 1024


class Action(Enum):
    NONE = 0
    SEND_IV = 1
    COMMAND = 2
    AUTH_FAILED = 3


@dataclass(frozen=True)
class FrameHeader:
    key_id: int
    tag_a: int
    tag_b: int


@dataclass
class _Ctx:
    iv: bytes = b""
    command_count: int = 0
    late_action_allowed: bool = False
    handoff_poll_seen: bool = False
    valid: bool = False


def increment_gcm_iv(iv: bytes) -> bytes:
    """Increment a 12-byte AES-GCM IV by 1 (big-endian carry)."""
    if len(iv) != GCM_IV_LEN:
        raise ValueError(f"Expected {GCM_IV_LEN}-byte GCM IV, got {len(iv)}")
    return ((int.from_bytes(iv, "big") + 1) & ((1 << 96) - 1)).to_bytes(GCM_IV_LEN, "big")


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-128-GCM and return (ciphertext, 2-byte tag prefix)."""
    enc = Cipher(algorithms.AES128(key), modes.GCM(iv)).encryptor()
    ct = enc.update(plaintext) + enc.finalize()
    return ct, enc.tag[:2]


def gcm_decrypt_verify(
    key: bytes, iv: bytes, ciphertext: bytes, expected_tag: bytes
) -> bytes | None:
    """Decrypt AES-128-GCM and verify the 2-byte tag prefix in constant time.

    OpenSSL / cryptography enforce min_tag_length >= 4 on GCM decryptors, so
    we decrypt the CTR stream, re-encrypt to derive the authentic 16-byte GCM
    tag via OpenSSL, and compare the 2-byte prefix in constant time.
    """
    if len(expected_tag) != 2 or len(iv) != GCM_IV_LEN:
        return None
    dec = Cipher(algorithms.AES128(key), modes.GCM(iv, b"\x00" * 16)).decryptor()
    plaintext = dec.update(ciphertext)
    enc = Cipher(algorithms.AES128(key), modes.GCM(iv)).encryptor()
    ct_check = enc.update(plaintext) + enc.finalize()
    if not (
        hmac.compare_digest(enc.tag[:2], expected_tag)
        and hmac.compare_digest(ct_check, ciphertext)
    ):
        return None
    return plaintext


class LockSession:
    def __init__(
        self,
        key: bytes,
        rng: Callable[[int], bytes] = os.urandom,
        expected_slot: int | None = None,
    ) -> None:
        self.key = key
        self._rng = rng
        # When set, IV requests for any other slot are ignored instead of being
        # treated as a session reset (an unauthenticated way to disrupt the keypad).
        self.expected_slot = expected_slot
        self.slot_id = expected_slot or 0
        self.active = _Ctx()
        self.pending = _Ctx()
        self.retired = _Ctx()
        self.iv_response = bytes([1, 0, GCM_MODE_BYTE, 0]) + bytes(GCM_IV_LEN + 4)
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

        ct = frame[HEADER_LEN:]
        if len(ct) > MAX_PAYLOAD:
            log.warning("Dropping frame with invalid payload length: %d", len(ct))
            self.retired = _Ctx()
            return Action.NONE

        wire_tag = bytes([self.header.tag_a, self.header.tag_b])
        matched_slot: str | None = None
        plaintext = b""
        cmd = DecodedCommand()

        for slot_name, candidate in (
            ("pending", self.pending),
            ("active", self.active),
            ("retired", self.retired),
        ):
            if not candidate.valid or candidate.command_count >= MAX_COMMANDS_PER_IV:
                continue
            cand_pt = gcm_decrypt_verify(self.key, candidate.iv, ct, wire_tag)
            if cand_pt is None:
                continue
            cand_cmd = decode_lock_command(cand_pt)
            if cand_cmd.type != CommandType.UNKNOWN:
                matched_slot = slot_name
                plaintext = cand_pt
                cmd = cand_cmd
                break
            if matched_slot is None:
                matched_slot = slot_name
                plaintext = cand_pt
                cmd = cand_cmd

        if matched_slot is None:
            log.warning("GCM tag verification failed; resetting session")
            self.reset()
            return Action.AUTH_FAILED

        uses_pending = matched_slot == "pending"
        uses_active = matched_slot == "active"
        uses_retired = matched_slot == "retired"

        if uses_active and self.retired.valid:
            self.retired = _Ctx()
        ctx = self.pending if uses_pending else self.active if uses_active else self.retired

        log.debug("RX %s", plaintext.hex(" "))
        self.command = cmd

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

        if uses_predecessor and cmd.type in (CommandType.LOCK, CommandType.UNLOCK):
            ctx.late_action_allowed = False
            log.info("Accepted one late action under predecessor IV")

        self.plaintext = plaintext
        self._response_iv = ctx.iv
        ctx.iv = increment_gcm_iv(ctx.iv)
        ctx.command_count += 1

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
        if iv is None:
            log.error("Cannot encrypt response: no matching RX IV context")
            return None
        self._response_iv = None
        if not plaintext:
            return bytes([0x01, header.key_id, header.tag_a, header.tag_b])
        ct, tag2 = gcm_encrypt(self.key, iv, plaintext)
        return bytes([0x01, header.key_id]) + tag2 + ct

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _is_iv_request(frame: bytes) -> bool:
        return len(frame) >= 8 and frame[:7] == bytes([MAGIC, 0, 0, 0, 0x0F, 0x21, 0x03])

    def _ensure_pending_iv(self) -> None:
        if self.pending.valid:
            self.iv_response = bytes([1, 0, GCM_MODE_BYTE, 0]) + self.pending.iv + bytes(4)
            return
        self.retired = _Ctx()
        if self.active.valid and self.slot_id == SLOT_VISION:
            self.active.late_action_allowed = True
            self.active.handoff_poll_seen = False
        elif self.active.valid:
            self.active.late_action_allowed = False
            self.active.handoff_poll_seen = False

        iv = self._rng(GCM_IV_LEN)
        retries = 0
        while self.active.valid and iv == self.active.iv and retries < 4:
            iv = self._rng(GCM_IV_LEN)
            retries += 1
        if self.active.valid and iv == self.active.iv:
            iv = iv[:-1] + bytes([iv[-1] ^ 0x01])
        self.pending = _Ctx(iv=iv, valid=True)
        self.iv_response = bytes([1, 0, GCM_MODE_BYTE, 0]) + iv + bytes(4)


__all__ = [
    "Action",
    "FrameHeader",
    "GCM_IV_LEN",
    "GCM_MODE_BYTE",
    "LockSession",
    "UnlockMethod",
    "gcm_decrypt_verify",
    "gcm_encrypt",
    "increment_gcm_iv",
]
