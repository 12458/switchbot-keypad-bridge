from skbridge.protocol import CommandType
from skbridge.session import (
    GCM_MODE_BYTE,
    Action,
    LockSession,
    gcm_decrypt_verify,
    gcm_encrypt,
    increment_gcm_iv,
)
from skbridge.state import KeypadState, respond

KEY = bytes(range(16))
WRONG_KEY = bytes(range(16, 32))
STATE_POLL = bytes([0x0F, 0x4F, 0x81, 0x00])
LOCK = bytes([0x0F, 0x4E, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00])
FINGERPRINT_UNLOCK = bytes([0x0F, 0x4E, 0x01, 0x03, 0x0C, 0x80, 0x00, 0x00])


def make_frame(iv: bytes, body: bytes, slot: int = 0xC6, key: bytes = KEY) -> bytes:
    ct, tag2 = gcm_encrypt(key, iv, body)
    return bytes([0x57, slot]) + tag2 + ct


def test_gcm_iv_then_unlock_roundtrip_and_nonce_increment():
    iv0 = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x00, 0xFF])
    s = LockSession(KEY, rng=lambda n: iv0[:n])
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    assert len(s.iv_response) == 20
    assert s.iv_response[:4] == bytes([0x01, 0x00, GCM_MODE_BYTE, 0x00])
    assert s.iv_response[16:] == bytes(4)
    iv = s.iv_response[4:16]
    assert iv == iv0

    frame0 = make_frame(iv, FINGERPRINT_UNLOCK)
    assert s.process_frame(frame0) is Action.COMMAND
    assert s.command.type is CommandType.UNLOCK and s.command.method.label == "fingerprint"

    reply = s.encrypt_response(s.header, respond(s.command, KeypadState()))
    assert reply is not None and reply[:2] == bytes([1, 0xC6])
    plain_reply = gcm_decrypt_verify(KEY, iv, reply[4:], reply[2:4])
    assert plain_reply == bytes([0x98, 0x08, 0x7F, 0x7F, 0x00])
    # Response IV is single-use.
    assert s.encrypt_response(s.header, b"\x01") is None

    # Next command uses big-endian incremented IV (...00FF -> ...0100).
    iv1 = increment_gcm_iv(iv)
    assert iv1[-2:] == bytes([0x01, 0x00])
    frame1 = make_frame(iv1, FINGERPRINT_UNLOCK)
    assert s.process_frame(frame1) is Action.COMMAND

    # Replaying frame1 (now stale) triggers AUTH_FAILED and wipes the session.
    assert s.process_frame(frame1) is Action.AUTH_FAILED
    assert s.process_frame(make_frame(increment_gcm_iv(iv1), STATE_POLL)) is Action.NONE


def test_bit_flip_cve_2026_8374_rejected_and_resets_session():
    iv = bytes(range(1, 13))
    s = LockSession(KEY, rng=lambda n: iv[:n])
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV

    captured = bytearray(make_frame(iv, LOCK))
    for i in range(len(LOCK)):
        captured[4 + i] ^= LOCK[i] ^ FINGERPRINT_UNLOCK[i]
    assert s.process_frame(bytes(captured)) is Action.AUTH_FAILED
    # Live IV was discarded on AUTH_FAILED.
    assert s.process_frame(make_frame(iv, LOCK)) is Action.NONE


def test_bad_tag_and_wrong_key_return_auth_failed():
    iv = bytes(range(2, 14))
    for bad_frame in (
        bytes([0x57, 0xC6, 0xFF, 0xFF]) + make_frame(iv, LOCK)[4:],
        make_frame(iv, LOCK, key=WRONG_KEY),
    ):
        s = LockSession(KEY, rng=lambda n: iv[:n])
        assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
        assert s.process_frame(bad_frame) is Action.AUTH_FAILED
        assert s.process_frame(make_frame(iv, LOCK)) is Action.NONE


def test_iv_request_for_another_slot_is_ignored_when_slot_is_expected():
    iv = bytes(range(1, 13))
    s = LockSession(KEY, rng=lambda n: iv[:n], expected_slot=0xC6)
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0x88])) is Action.NONE
    assert s.slot_id == 0xC6
    assert s.process_frame(make_frame(iv, FINGERPRINT_UNLOCK)) is Action.COMMAND


def test_vision_fast_unlock_handoff_under_gcm():
    ivs = iter([bytes(range(10, 22)), bytes(range(30, 42))])
    s = LockSession(KEY, rng=lambda n: next(ivs)[:n])

    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    iv_old = s.iv_response[4:16]
    assert s.process_frame(make_frame(iv_old, STATE_POLL)) is Action.COMMAND
    iv_old = increment_gcm_iv(iv_old)

    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    iv_new = s.iv_response[4:16]
    assert s.process_frame(make_frame(iv_new, STATE_POLL)) is Action.COMMAND
    iv_new = increment_gcm_iv(iv_new)

    # One late unlock encrypted under retired iv_old succeeds.
    assert s.process_frame(make_frame(iv_old, FINGERPRINT_UNLOCK)) is Action.COMMAND
    assert s.command.type is CommandType.UNLOCK
    # Continuing under iv_new works.
    assert s.process_frame(make_frame(iv_new, STATE_POLL)) is Action.COMMAND
