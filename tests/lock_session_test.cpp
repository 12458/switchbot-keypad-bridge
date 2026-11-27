#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

#include "components/switchbot_keypad_bridge/aes_gcm.h"
#include "components/switchbot_keypad_bridge/lock_session.h"

namespace {

using esphome::switchbot_keypad_bridge::CommandType;
using esphome::switchbot_keypad_bridge::LockSession;
using esphome::switchbot_keypad_bridge::UnlockMethod;
using esphome::switchbot_keypad_bridge::aes_gcm_decrypt_verify_tag;
using esphome::switchbot_keypad_bridge::aes_gcm_encrypt_raw_key;
using esphome::switchbot_keypad_bridge::increment_gcm_iv;

constexpr std::array<uint8_t, 16> TEST_KEY = {
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
    0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F};
constexpr std::array<uint8_t, 16> WRONG_KEY = {
    0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00};

constexpr uint8_t SLOT_VISION = 0xC6;
constexpr uint8_t SLOT_TOUCH = 0x88;
constexpr std::array<uint8_t, 4> STATE_POLL = {0x0F, 0x4F, 0x81, 0x00};
constexpr std::array<uint8_t, 8> LOCK = {0x0F, 0x4E, 0x01, 0x03,
                                         0x00, 0x00, 0x00, 0x00};
constexpr std::array<uint8_t, 8> UNLOCK = {0x0F, 0x4E, 0x01, 0x03,
                                           0x04, 0x80, 0x00, 0x00};
constexpr std::array<uint8_t, 8> FINGERPRINT_UNLOCK = {
    0x0F, 0x4E, 0x01, 0x03, 0x0C, 0x80, 0x00, 0x00};
constexpr std::array<uint8_t, 8> PALM_UNLOCK = {
    0x0F, 0x4E, 0x01, 0x03, 0x20, 0x80, 0x00, 0x00};
constexpr std::array<uint8_t, 8> UNKNOWN_METHOD_UNLOCK = {
    0x0F, 0x4E, 0x01, 0x03, 0x7C, 0x80, 0x00, 0x00};
constexpr std::array<uint8_t, 2> DOORBELL = {0x01, 0x03};
constexpr std::array<uint8_t, 4> UNKNOWN = {0xAA, 0xBB, 0xCC, 0xDD};

std::deque<uint32_t> random_values;

std::array<uint8_t, 12> make_iv(uint8_t first) {
  std::array<uint8_t, 12> iv{};
  for (size_t i = 0; i < iv.size(); ++i) {
    iv[i] = static_cast<uint8_t>(first + i);
  }
  return iv;
}

std::array<uint8_t, 12> next_iv_of(std::array<uint8_t, 12> iv, size_t steps = 1) {
  for (size_t i = 0; i < steps; ++i) {
    increment_gcm_iv(iv);
  }
  return iv;
}

void queue_iv(const std::array<uint8_t, 12> &iv) {
  for (size_t i = 0; i < iv.size(); i += sizeof(uint32_t)) {
    uint32_t word;
    std::memcpy(&word, iv.data() + i, sizeof(word));
    random_values.push_back(word);
  }
}

std::string iv_request(uint8_t slot = SLOT_VISION) {
  const uint8_t bytes[8] = {0x57, 0x00, 0x00, 0x00, 0x0F, 0x21, 0x03, slot};
  return {reinterpret_cast<const char *>(bytes), sizeof(bytes)};
}

std::array<uint8_t, 12> response_iv(const LockSession &session) {
  assert(session.iv_response_size() == 20);
  assert(session.iv_response()[0] == 0x01);
  assert(session.iv_response()[1] == 0x00);
  assert(session.iv_response()[2] == LockSession::GCM_MODE_BYTE);
  assert(session.iv_response()[3] == 0x00);
  for (size_t i = 16; i < 20; ++i) {
    assert(session.iv_response()[i] == 0x00);
  }
  std::array<uint8_t, 12> iv{};
  std::memcpy(iv.data(), session.iv_response() + 4, iv.size());
  return iv;
}

template<size_t N>
std::string encrypted_frame(const std::array<uint8_t, 12> &iv,
                            const std::array<uint8_t, N> &plaintext,
                            uint8_t slot = SLOT_VISION,
                            const std::array<uint8_t, 16> &key = TEST_KEY) {
  std::vector<uint8_t> wire(LockSession::HEADER_LEN + plaintext.size());
  uint8_t tag[16]{};
  const bool ok = aes_gcm_encrypt_raw_key(
      key.data(), iv.data(), plaintext.data(),
      wire.data() + LockSession::HEADER_LEN, plaintext.size(), tag);
  assert(ok);
  wire[0] = 0x57;
  wire[1] = slot;
  wire[2] = tag[0];
  wire[3] = tag[1];
  return {reinterpret_cast<const char *>(wire.data()), wire.size()};
}

void assert_response_uses_iv(LockSession &session,
                             const std::array<uint8_t, 12> &iv) {
  const uint8_t plaintext[3] = {0x81, 0x08, 0x08};
  uint8_t packet[LockSession::MAX_PACKET]{};
  const size_t size = session.encrypt_response(session.header(), plaintext,
                                               sizeof(plaintext), packet);
  assert(size == LockSession::HEADER_LEN + sizeof(plaintext));
  assert(packet[0] == 0x01);
  assert(packet[1] == session.header().key_id);

  uint8_t decoded[sizeof(plaintext)]{};
  const uint8_t wire_tag[2] = {packet[2], packet[3]};
  const bool ok = aes_gcm_decrypt_verify_tag(
      TEST_KEY.data(), iv.data(), packet + LockSession::HEADER_LEN, decoded,
      sizeof(decoded), wire_tag);
  assert(ok);
  assert(std::memcmp(decoded, plaintext, sizeof(plaintext)) == 0);

  // Response IV is single-use: a second response for the same command fails.
  assert(session.encrypt_response(session.header(), plaintext,
                                  sizeof(plaintext), packet) == 0);
}

void assert_dropped_without_response(LockSession &session,
                                     const std::string &frame,
                                     LockSession::Action expected = LockSession::Action::NONE) {
  assert(session.process_frame(frame) == expected);
  assert(session.plaintext_size() == 0);
  const uint8_t reply[3] = {0x81, 0x08, 0x08};
  uint8_t packet[LockSession::MAX_PACKET]{};
  assert(session.encrypt_response(session.header(), reply, sizeof(reply),
                                  packet) == 0);
}

void test_gcm_iv_response_and_nonce_increment() {
  LockSession session;
  session.set_aes_key(TEST_KEY);

  // Choose an IV ending in 0x00, 0xFF to exercise big-endian carry.
  std::array<uint8_t, 12> iv = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                0x07, 0x08, 0x09, 0x0A, 0x00, 0xFF};
  queue_iv(iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(response_iv(session) == iv);

  // Command 0 at iv = ...00FF succeeds and replies using ...00FF.
  const std::string unlock0 = encrypted_frame(iv, UNLOCK);
  assert(session.process_frame(unlock0) == LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::UNLOCK);
  assert(session.command().method == UnlockMethod::PIN);
  assert_response_uses_iv(session, iv);

  // Command 1 at iv+1 = ...0100 (same UNLOCK action, fresh nonce) succeeds.
  const auto iv1 = next_iv_of(iv, 1);
  assert(iv1[10] == 0x01 && iv1[11] == 0x00);
  const std::string unlock1 = encrypted_frame(iv1, UNLOCK);
  assert(session.process_frame(unlock1) == LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::UNLOCK);
  assert_response_uses_iv(session, iv1);

  // Replaying command 1 (now stale because context advanced to ...0101) fails
  // GCM authentication and resets the session immediately.
  assert_dropped_without_response(session, unlock1, LockSession::Action::AUTH_FAILED);

  // Session was wiped on AUTH_FAILED: even a valid frame for ...0101 is dropped
  // until a new IV is negotiated.
  const auto iv2 = next_iv_of(iv, 2);
  assert_dropped_without_response(session, encrypted_frame(iv2, STATE_POLL),
                                  LockSession::Action::NONE);
}

void test_bit_flip_cve_2026_8374_is_rejected_and_resets_session() {
  LockSession session;
  session.set_aes_key(TEST_KEY);

  const auto iv = make_iv(0x12);
  queue_iv(iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);

  // Capture a genuine LOCK frame and XOR-flip ciphertext bytes to turn it into
  // an UNLOCK frame (the CVE-2026-8374 attack that succeeded under AES-CTR).
  std::string forged = encrypted_frame(iv, LOCK);
  for (size_t i = 0; i < LOCK.size(); ++i) {
    forged[LockSession::HEADER_LEN + i] = static_cast<char>(
        static_cast<uint8_t>(forged[LockSession::HEADER_LEN + i]) ^ LOCK[i] ^
        FINGERPRINT_UNLOCK[i]);
  }
  assert_dropped_without_response(session, forged, LockSession::Action::AUTH_FAILED);

  // After AUTH_FAILED the session is cleared, preventing tag brute-forcing on
  // the same IV.
  assert_dropped_without_response(session, encrypted_frame(iv, LOCK),
                                  LockSession::Action::NONE);
}

void test_bad_tag_and_wrong_key_fail_and_reset() {
  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    const auto iv = make_iv(0x14);
    queue_iv(iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);

    std::string bad_tag = encrypted_frame(iv, LOCK);
    bad_tag[2] = static_cast<char>(static_cast<uint8_t>(bad_tag[2]) ^ 0x01);
    assert_dropped_without_response(session, bad_tag, LockSession::Action::AUTH_FAILED);
    assert_dropped_without_response(session, encrypted_frame(iv, LOCK),
                                    LockSession::Action::NONE);
  }
  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    const auto iv = make_iv(0x16);
    queue_iv(iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);

    const std::string wrong_key = encrypted_frame(iv, UNLOCK, SLOT_VISION, WRONG_KEY);
    assert_dropped_without_response(session, wrong_key, LockSession::Action::AUTH_FAILED);
    assert_dropped_without_response(session, encrypted_frame(iv, UNLOCK),
                                    LockSession::Action::NONE);
  }
}

void test_iv_handoff_and_reconnect() {
  LockSession session;
  session.set_aes_key(TEST_KEY);

  auto active_iv = make_iv(0x10);
  queue_iv(active_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(response_iv(session) == active_iv);

  assert(session.process_frame(encrypted_frame(active_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::STATE_POLL);
  assert_response_uses_iv(session, active_iv);
  increment_gcm_iv(active_iv);

  // A BLE reconnect clears transient transport state while preserving the IV.
  session.reset_transport();
  assert(session.process_frame(encrypted_frame(active_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, active_iv);
  increment_gcm_iv(active_iv);

  auto pending_iv = make_iv(0x30);
  queue_iv(pending_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(response_iv(session) == pending_iv);

  // Queue the next generation as a sentinel. Same-slot retries must not consume
  // it or replace the uncommitted pending IV, even across reconnects.
  const auto next_iv = make_iv(0x50);
  queue_iv(next_iv);
  session.reset_transport();
  for (size_t i = 0; i < 3; ++i) {
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(response_iv(session) == pending_iv);
  }

  // Delayed state poll under active_iv still works while pending_iv is open.
  assert(session.process_frame(encrypted_frame(active_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::STATE_POLL);
  assert_response_uses_iv(session, active_iv);
  increment_gcm_iv(active_iv);

  // Reconnect revoked the one-connection Fast Unlock overlap.
  assert_dropped_without_response(session, encrypted_frame(active_iv, LOCK));
  assert_dropped_without_response(session,
                                  encrypted_frame(active_iv, FINGERPRINT_UNLOCK));

  // First command under pending_iv promotes it and advances its nonce.
  assert(session.process_frame(encrypted_frame(pending_iv, LOCK)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::LOCK);
  assert_response_uses_iv(session, pending_iv);
  increment_gcm_iv(pending_iv);

  // Doorbell works repeatedly with incrementing GCM nonces.
  assert(session.process_frame(encrypted_frame(pending_iv, DOORBELL)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::DOORBELL);
  increment_gcm_iv(pending_iv);
  assert(session.process_frame(encrypted_frame(pending_iv, DOORBELL)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::DOORBELL);
  increment_gcm_iv(pending_iv);

  // Next IV request consumes the queued sentinel.
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(response_iv(session) == next_iv);

  // Delayed poll + one late Fast Unlock under pending_iv.
  assert(session.process_frame(encrypted_frame(pending_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, pending_iv);
  increment_gcm_iv(pending_iv);
  assert(session.process_frame(encrypted_frame(pending_iv, UNLOCK)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::UNLOCK);
  assert_response_uses_iv(session, pending_iv);
  increment_gcm_iv(pending_iv);

  // Retrying the same IV negotiation cannot re-arm the predecessor capability.
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(response_iv(session) == next_iv);
  assert_dropped_without_response(session,
                                  encrypted_frame(pending_iv, FINGERPRINT_UNLOCK));

  // Switching to next_iv commits it and discards pending_iv.
  assert(session.process_frame(encrypted_frame(next_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, next_iv);

  // Full crypto reset rejects the formerly active IV.
  session.reset();
  assert_dropped_without_response(
      session, encrypted_frame(next_iv_of(next_iv), STATE_POLL));
}

void test_fast_unlock_after_pending_promotion() {
  LockSession session;
  session.set_aes_key(TEST_KEY);

  auto active_iv = make_iv(0x21);
  queue_iv(active_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(session.process_frame(encrypted_frame(active_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  increment_gcm_iv(active_iv);

  auto next_iv = make_iv(0x41);
  queue_iv(next_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(session.process_frame(encrypted_frame(next_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, next_iv);
  increment_gcm_iv(next_iv);

  // One late unlock under retired active_iv succeeds.
  assert(session.process_frame(encrypted_frame(active_iv, FINGERPRINT_UNLOCK)) ==
         LockSession::Action::COMMAND);
  assert(session.command().type == CommandType::UNLOCK);
  assert(session.command().method == UnlockMethod::FINGERPRINT);
  assert_response_uses_iv(session, active_iv);

  // Next frame under next_iv continues cleanly.
  assert(session.process_frame(encrypted_frame(next_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, next_iv);
}

void test_fast_unlock_before_pending_promotion() {
  LockSession session;
  session.set_aes_key(TEST_KEY);

  auto predecessor_iv = make_iv(0x2E);
  const auto pending_iv = make_iv(0x4E);
  queue_iv(predecessor_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  increment_gcm_iv(predecessor_iv);

  queue_iv(pending_iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);

  assert(session.process_frame(encrypted_frame(predecessor_iv, PALM_UNLOCK)) ==
         LockSession::Action::COMMAND);
  assert(session.command().method == UnlockMethod::PALM);
  assert_response_uses_iv(session, predecessor_iv);
  increment_gcm_iv(predecessor_iv);

  // One-shot consumed: a second predecessor action is dropped.
  assert_dropped_without_response(session, encrypted_frame(predecessor_iv, LOCK));

  assert(session.process_frame(encrypted_frame(pending_iv, STATE_POLL)) ==
         LockSession::Action::COMMAND);
  assert_response_uses_iv(session, pending_iv);
}

void test_late_lock_and_rejected_predecessor_close_handoff() {
  for (bool promote_pending : {false, true}) {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    auto predecessor_iv = make_iv(promote_pending ? 0x62 : 0x60);
    auto current_iv = make_iv(promote_pending ? 0x63 : 0x61);
    queue_iv(predecessor_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);

    queue_iv(current_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    if (promote_pending) {
      assert(session.process_frame(encrypted_frame(current_iv, STATE_POLL)) ==
             LockSession::Action::COMMAND);
      increment_gcm_iv(current_iv);
    }

    assert(session.process_frame(encrypted_frame(predecessor_iv, LOCK)) ==
           LockSession::Action::COMMAND);
    assert(session.command().type == CommandType::LOCK);
    assert_response_uses_iv(session, predecessor_iv);
    assert(session.process_frame(encrypted_frame(current_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
  }

  // Unsupported or non-action predecessor attempt closes the one-shot window.
  for (const auto &bad : {std::vector<uint8_t>(UNKNOWN.begin(), UNKNOWN.end()),
                          std::vector<uint8_t>(DOORBELL.begin(), DOORBELL.end()),
                          std::vector<uint8_t>(UNKNOWN_METHOD_UNLOCK.begin(),
                                               UNKNOWN_METHOD_UNLOCK.end())}) {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    auto predecessor_iv = make_iv(0x27);
    auto current_iv = make_iv(0x47);
    queue_iv(predecessor_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);

    queue_iv(current_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);

    // Build wire frame for arbitrary-length vector.
    std::vector<uint8_t> wire(LockSession::HEADER_LEN + bad.size());
    uint8_t tag[16]{};
    assert(aes_gcm_encrypt_raw_key(TEST_KEY.data(), predecessor_iv.data(),
                                   bad.data(), wire.data() + LockSession::HEADER_LEN,
                                   bad.size(), tag));
    wire[0] = 0x57;
    wire[1] = SLOT_VISION;
    wire[2] = tag[0];
    wire[3] = tag[1];
    const std::string bad_frame(reinterpret_cast<const char *>(wire.data()), wire.size());

    assert_dropped_without_response(session, bad_frame);
    assert_dropped_without_response(
        session, encrypted_frame(predecessor_iv, FINGERPRINT_UNLOCK));
    assert(session.process_frame(encrypted_frame(current_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
  }
}

void test_poll_budget_and_unsupported_pending_close_handoff() {
  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    auto predecessor_iv = make_iv(0x70);
    const auto pending_iv = make_iv(0x71);
    queue_iv(predecessor_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);

    queue_iv(pending_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);

    // Second predecessor poll closed the late-action allowance.
    assert_dropped_without_response(
        session, encrypted_frame(predecessor_iv, FINGERPRINT_UNLOCK));
    assert(session.process_frame(encrypted_frame(pending_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
  }

  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    auto predecessor_iv = make_iv(0x3E);
    const auto next_iv = make_iv(0x5E);
    queue_iv(predecessor_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(predecessor_iv);

    queue_iv(next_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert_dropped_without_response(session, encrypted_frame(next_iv, UNKNOWN));
    assert_dropped_without_response(session,
                                    encrypted_frame(next_iv, UNKNOWN_METHOD_UNLOCK));
    assert_dropped_without_response(session, encrypted_frame(predecessor_iv, LOCK));
    assert(session.process_frame(encrypted_frame(predecessor_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    assert_response_uses_iv(session, predecessor_iv);
    assert(session.process_frame(encrypted_frame(next_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
  }
}

void test_slot_change_and_expected_slot() {
  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    const auto vision_iv = make_iv(0x80);
    const auto touch_iv = make_iv(0x90);
    queue_iv(vision_iv);
    assert(session.process_frame(iv_request(SLOT_VISION)) ==
           LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(vision_iv, STATE_POLL, SLOT_VISION)) ==
           LockSession::Action::COMMAND);

    queue_iv(touch_iv);
    assert(session.process_frame(iv_request(SLOT_TOUCH)) ==
           LockSession::Action::SEND_IV);
    assert_dropped_without_response(
        session, encrypted_frame(next_iv_of(vision_iv), STATE_POLL, SLOT_VISION));
    assert(session.process_frame(encrypted_frame(touch_iv, UNLOCK, SLOT_TOUCH)) ==
           LockSession::Action::COMMAND);
  }

  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    session.set_expected_slot(SLOT_VISION);

    const auto vision_iv = make_iv(0xA0);
    queue_iv(vision_iv);
    assert(session.process_frame(iv_request(SLOT_VISION)) ==
           LockSession::Action::SEND_IV);
    assert(session.process_frame(iv_request(SLOT_TOUCH)) ==
           LockSession::Action::NONE);
    assert(session.process_frame(encrypted_frame(vision_iv, UNLOCK, SLOT_VISION)) ==
           LockSession::Action::COMMAND);
  }
}

void test_iv_collision_and_missing_key_and_malformed_requests() {
  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    auto first_iv = make_iv(0xB0);
    queue_iv(first_iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert(session.process_frame(encrypted_frame(first_iv, STATE_POLL)) ==
           LockSession::Action::COMMAND);
    increment_gcm_iv(first_iv);

    // Queue 5 identical IVs matching active_.iv so the collision breaker flips
    // the last byte after exhausting retries.
    for (int i = 0; i < 5; ++i) {
      queue_iv(first_iv);
    }
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    const auto resolved = response_iv(session);
    assert(resolved != first_iv);
    assert(resolved[11] == static_cast<uint8_t>(first_iv[11] ^ 0x01));
  }

  {
    LockSession session;
    // Key not set: IV request succeeds, encrypted frame dropped cleanly.
    const auto iv = make_iv(0xC0);
    queue_iv(iv);
    assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
    assert_dropped_without_response(session, encrypted_frame(iv, UNLOCK));
  }

  {
    LockSession session;
    session.set_aes_key(TEST_KEY);
    const uint8_t bad_req[8] = {0x57, 0x01, 0x00, 0x00, 0x0F, 0x21, 0x03, SLOT_VISION};
    assert_dropped_without_response(
        session, {reinterpret_cast<const char *>(bad_req), sizeof(bad_req)});
  }
}

void compute_stub_tag(const uint8_t key[16], const uint8_t iv[12],
                      const uint8_t *ciphertext, size_t length, uint8_t tag[16]) {
  // Deterministic keyed hash over (key, iv, length, ciphertext) for host tests.
  uint64_t h1 = 0xCBF29CE484222325ULL;
  uint64_t h2 = 0x84222325CBF29CE4ULL;
  auto mix = [&](uint8_t byte) {
    h1 = (h1 ^ byte) * 0x100000001B3ULL;
    h2 = (h2 ^ static_cast<uint8_t>(byte + 0x5A)) * 0x100000001B3ULL;
  };
  for (size_t i = 0; i < 16; ++i) mix(key[i]);
  for (size_t i = 0; i < 12; ++i) mix(iv[i]);
  mix(static_cast<uint8_t>(length & 0xFF));
  mix(static_cast<uint8_t>((length >> 8) & 0xFF));
  for (size_t i = 0; i < length; ++i) mix(ciphertext[i]);
  std::memcpy(tag, &h1, 8);
  std::memcpy(tag + 8, &h2, 8);
}

std::array<uint8_t, 16> make_ctr_iv(uint8_t first) {
  std::array<uint8_t, 16> iv{};
  for (size_t i = 0; i < iv.size(); ++i) {
    iv[i] = static_cast<uint8_t>(first + i);
  }
  return iv;
}

void queue_ctr_iv(const std::array<uint8_t, 16> &iv) {
  for (size_t i = 0; i < iv.size(); i += sizeof(uint32_t)) {
    uint32_t word;
    std::memcpy(&word, iv.data() + i, sizeof(word));
    random_values.push_back(word);
  }
}

template<size_t N>
std::string ctr_frame(const std::array<uint8_t, 16> &iv,
                      const std::array<uint8_t, N> &plaintext,
                      uint8_t slot = SLOT_VISION) {
  std::vector<uint8_t> wire(LockSession::HEADER_LEN + plaintext.size());
  const bool ok = esphome::switchbot_keypad_bridge::aes_ctr_xcrypt_raw_key(
      TEST_KEY.data(), iv.data(), plaintext.data(),
      wire.data() + LockSession::HEADER_LEN, plaintext.size());
  assert(ok);
  wire[0] = 0x57;
  wire[1] = slot;
  wire[2] = iv[0];
  wire[3] = iv[1];
  return {reinterpret_cast<const char *>(wire.data()), wire.size()};
}

void test_legacy_ctr_session() {
  LockSession session;
  session.set_aes_key(TEST_KEY);
  session.set_legacy_ctr(true);

  const auto iv = make_ctr_iv(0x30);
  queue_ctr_iv(iv);
  assert(session.process_frame(iv_request()) == LockSession::Action::SEND_IV);
  assert(session.iv_response_size() == 20);
  assert(session.iv_response()[0] == 0x01 && session.iv_response()[1] == 0x00);
  assert(session.iv_response()[2] == 0x00 && session.iv_response()[3] == 0x00);
  assert(std::memcmp(session.iv_response() + 4, iv.data(), 16) == 0);

  // Poll commits the IV; the response echoes the seq bytes and decrypts back.
  assert(session.process_frame(ctr_frame(iv, STATE_POLL)) == LockSession::Action::COMMAND);
  assert(session.command().type == esphome::switchbot_keypad_bridge::CommandType::STATE_POLL);
  const uint8_t reply[3] = {0x81, 0x08, 0x08};
  uint8_t packet[LockSession::MAX_PACKET]{};
  assert(session.encrypt_response(session.header(), reply, sizeof(reply), packet) ==
         LockSession::HEADER_LEN + sizeof(reply));
  assert(packet[2] == iv[0] && packet[3] == iv[1]);
  uint8_t back[3]{};
  assert(esphome::switchbot_keypad_bridge::aes_ctr_xcrypt_raw_key(
      TEST_KEY.data(), iv.data(), packet + 4, back, sizeof(back)));
  assert(std::memcmp(back, reply, sizeof(reply)) == 0);

  // The CTR IV does not advance; an unlock is accepted once and a replay of
  // the identical frame is dropped, while a second poll still works.
  assert(session.process_frame(ctr_frame(iv, UNLOCK)) == LockSession::Action::COMMAND);
  assert(session.command().type == esphome::switchbot_keypad_bridge::CommandType::UNLOCK);
  assert(session.process_frame(ctr_frame(iv, UNLOCK)) == LockSession::Action::NONE);
  assert(session.process_frame(ctr_frame(iv, STATE_POLL)) == LockSession::Action::COMMAND);

  // Unknown seq bytes are dropped without the GCM auth-failure reset.
  auto other = iv;
  other[0] ^= 0xFF;
  assert(session.process_frame(ctr_frame(other, UNLOCK)) == LockSession::Action::NONE);
  assert(session.process_frame(ctr_frame(iv, STATE_POLL)) == LockSession::Action::COMMAND);
}

}  // namespace

uint32_t esp_random() {
  assert(!random_values.empty());
  const uint32_t value = random_values.front();
  random_values.pop_front();
  return value;
}

namespace esphome {
namespace switchbot_keypad_bridge {

bool aes_ctr_xcrypt_raw_key(const uint8_t key[16], const uint8_t iv[16],
                            const uint8_t *input, uint8_t *output, size_t length) {
  for (size_t i = 0; i < length; ++i) {
    output[i] = static_cast<uint8_t>(input[i] ^ iv[i % 16] ^ key[(i + 5) % 16]);
  }
  return true;
}

bool aes_gcm_encrypt_raw_key(const uint8_t key[16], const uint8_t iv[12],
                             const uint8_t *input, uint8_t *output,
                             size_t length, uint8_t tag[16]) {
  for (size_t i = 0; i < length; ++i) {
    output[i] = static_cast<uint8_t>(input[i] ^ iv[i % 12] ^ key[i % 16]);
  }
  compute_stub_tag(key, iv, output, length, tag);
  return true;
}

bool aes_gcm_decrypt_verify_tag(const uint8_t key[16], const uint8_t iv[12],
                                const uint8_t *input, uint8_t *output,
                                size_t length, const uint8_t expected_tag[2]) {
  uint8_t computed_tag[16]{};
  compute_stub_tag(key, iv, input, length, computed_tag);
  if (((computed_tag[0] ^ expected_tag[0]) | (computed_tag[1] ^ expected_tag[1])) != 0) {
    std::memset(output, 0, length);
    return false;
  }
  for (size_t i = 0; i < length; ++i) {
    output[i] = static_cast<uint8_t>(input[i] ^ iv[i % 12] ^ key[i % 16]);
  }
  return true;
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome

int main() {
  test_gcm_iv_response_and_nonce_increment();
  test_bit_flip_cve_2026_8374_is_rejected_and_resets_session();
  test_bad_tag_and_wrong_key_fail_and_reset();
  test_iv_handoff_and_reconnect();
  test_fast_unlock_after_pending_promotion();
  test_fast_unlock_before_pending_promotion();
  test_late_lock_and_rejected_predecessor_close_handoff();
  test_poll_budget_and_unsupported_pending_close_handoff();
  test_slot_change_and_expected_slot();
  test_iv_collision_and_missing_key_and_malformed_requests();
  test_legacy_ctr_session();
  assert(random_values.empty());
  return 0;
}
