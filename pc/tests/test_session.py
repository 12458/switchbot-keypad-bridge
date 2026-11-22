from skbridge.protocol import CommandType
from skbridge.session import Action, LockSession, _xcrypt
from skbridge.state import KeypadState, respond

KEY = bytes(range(16))


def test_iv_then_unlock_roundtrip():
    s = LockSession(KEY, rng=lambda n: bytes(range(1, n + 1)))
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    iv = s.iv_response[4:]
    body = bytes([0x0F, 0x4E, 0x01, 0x03, 0x0C, 0x80, 0x00, 0x00])
    frame = bytes([0x57, 0xC6, iv[0], iv[1]]) + _xcrypt(KEY, iv, body)
    assert s.process_frame(frame) is Action.COMMAND
    assert s.command.type is CommandType.UNLOCK and s.command.method.label == "fingerprint"
    reply = s.encrypt_response(s.header, respond(s.command, KeypadState()))
    assert reply[:4] == bytes([1, 0xC6, iv[0], iv[1]])
    # Replaying the same unlock under the same IV is dropped.
    assert s.process_frame(frame) is Action.NONE


def test_iv_request_for_another_slot_is_ignored_when_slot_is_expected():
    s = LockSession(KEY, rng=lambda n: bytes(range(1, n + 1)), expected_slot=0xC6)
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0xC6])) is Action.SEND_IV
    iv = s.iv_response[4:]
    # A request naming another slot must not reset the live session.
    assert s.process_frame(bytes([0x57, 0, 0, 0, 0x0F, 0x21, 0x03, 0x88])) is Action.NONE
    assert s.slot_id == 0xC6
    body = bytes([0x0F, 0x4E, 0x01, 0x03, 0x0C, 0x80, 0x00, 0x00])
    frame = bytes([0x57, 0xC6, iv[0], iv[1]]) + _xcrypt(KEY, iv, body)
    assert s.process_frame(frame) is Action.COMMAND
