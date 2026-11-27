#pragma once

// Encrypted-session state machine for the emulated SwitchBot Lock: token-slot
// learning, IV negotiation, frame validation, and AES-128-GCM transport crypto
// (post-CVE-2026-8374). Bytes in, decoded commands out — no NimBLE and no
// ESPHome entities, so the entire validation pipeline lives in one reviewable
// place. The bridge owns the transport (BLE notify, disconnect/backoff on auth
// failure) and the business logic (lock state, entity publishing) on top of it.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "lock_protocol.h"

namespace esphome {
namespace switchbot_keypad_bridge {

// 4-byte transport header carried on every encrypted exchange. Under SwitchBot
// AES-128-GCM, bytes 2..3 carry the first two bytes of the 16-byte GCM tag.
struct FrameHeader {
  uint8_t key_id;
  uint8_t tag_a;
  uint8_t tag_b;
};

class LockSession {
 public:
  static constexpr size_t HEADER_LEN = 4;   // [0x57|0x01, key_id, tag_a, tag_b]
  static constexpr size_t MAX_PAYLOAD = 32;
  static constexpr size_t MAX_PACKET = HEADER_LEN + MAX_PAYLOAD;
  static constexpr size_t AES_KEY_SIZE = 16;
  static constexpr size_t GCM_IV_SIZE = 12;
  static constexpr uint8_t GCM_MODE_BYTE = 0x01;

  // Outcome of feeding one received frame into the session.
  enum class Action : uint8_t {
    NONE,         // frame dropped — the reason has been logged
    SEND_IV,      // IV request handled: notify iv_response()
    COMMAND,      // authenticated, decrypted and decoded: header()/command() valid
    AUTH_FAILED,  // GCM tag verification failed; session reset, caller should disconnect
  };

  // Select the transport cipher. Default is AES-128-GCM. Legacy AES-CTR is for
  // keypads that have not received the CVE-2026-8374 firmware: CTR has no
  // authentication, so only enable it deliberately. Resets the session.
  void set_legacy_ctr(bool enabled) {
    this->legacy_ctr_ = enabled;
    this->reset();
  }
  bool legacy_ctr() const { return this->legacy_ctr_; }

  // Point the session at the 16-byte AES-128 shared key. The bridge owns key
  // generation and NVS persistence (including reset-pairing rotation).
  void set_aes_key(const std::array<uint8_t, AES_KEY_SIZE> &key) {
    this->aes_key_ = key;
    this->has_key_ = true;
  }

  // Drop the crypto session state. Used when the shared key changes, on pairing
  // reset, on IV expiry, or on GCM tag verification failure.
  void reset();

  // Clear transient decoded-frame state while preserving active/pending IVs.
  // A transport boundary revokes the one-shot Fast Unlock overlap, which is
  // valid only within one BLE connection.
  void reset_transport();

  // Forget the learned token slot as well (pairing reset only).
  void forget_slot() { this->slot_id_ = 0x00; }

  // Slot the paired keypad uses (0x88 Original/Touch, 0xC6 Vision), or 0 when
  // not known yet. When set, IV requests naming any other slot are ignored
  // instead of being treated as a session reset: that request is
  // unauthenticated, so honouring it would let anyone in radio range drop the
  // keypad's live IV.
  void set_expected_slot(uint8_t slot) { this->expected_slot_ = slot; }

  // Validate, authenticate, decrypt and decode one received frame. On COMMAND
  // the decoded result is available via header()/command() until the next call.
  Action process_frame(const std::string &frame);

  // Valid after process_frame() returned COMMAND.
  const FrameHeader &header() const { return this->header_; }
  const DecodedCommand &command() const { return this->command_; }
  const uint8_t *plaintext() const { return this->plaintext_.data(); }
  size_t plaintext_size() const { return this->plaintext_size_; }

  // The 20-byte session-IV response to notify after SEND_IV:
  // GCM: [0x01, 0x00, 0x01, 0x00, IV(12), 0x00, 0x00, 0x00, 0x00].
  // CTR: [0x01, 0x00, 0x00, 0x00, IV(16)]. Byte 2 selects the cipher.
  const uint8_t *iv_response() const { return this->iv_response_.data(); }
  size_t iv_response_size() const { return this->iv_response_.size(); }

  // Encrypt `plaintext` into a notify-ready packet
  // [0x01, key_id, tag[0], tag[1], ciphertext…] written to `out` (which must
  // hold MAX_PACKET bytes). Returns the packet length, 0 on failure (logged).
  size_t encrypt_response(const FrameHeader &header, const uint8_t *plaintext,
                          size_t length, uint8_t out[MAX_PACKET]);

 private:
  static constexpr uint32_t MAX_COMMANDS_PER_IV = 1024;
  static constexpr size_t AES_IV_SIZE = 16;  // GCM uses the first 12 bytes
  static constexpr size_t CREDENTIAL_INDEX_COUNT = 256;
  static constexpr size_t UNLOCK_HISTORY_BYTES = CREDENTIAL_INDEX_COUNT / 8;

  bool is_iv_request_(const std::string &frame) const;
  void ensure_pending_iv_();
  void clear_transient_();

  std::array<uint8_t, AES_KEY_SIZE> aes_key_{};
  bool has_key_{false};

  // Token-slot key_id the keypad uses post-pairing. Auto-learned from the
  // IV-request frame the keypad sends when it starts a logical session
  // (Original/Touch=0x88, Vision/Vision Pro=0xC6, ...). 0x00 = not yet seen;
  // no encrypted frame is accepted until an IV handshake has set it.
  uint8_t slot_id_{0x00};
  uint8_t expected_slot_{0x00};

  // A 12-byte GCM IV and its monotonic command counter form one logical crypto
  // generation. Each accepted encrypted command increments `iv` by +1
  // (big-endian), so previously accepted frames cannot be replayed. A new IV
  // remains pending until the keypad proves it switched by authenticating a
  // frame under it.
  struct CryptoContext {
    std::array<uint8_t, AES_IV_SIZE> iv{};
    // Legacy CTR only: the IV never advances, so accepted actions are
    // remembered for the IV's lifetime to reject replays.
    std::array<std::array<uint8_t, UNLOCK_HISTORY_BYTES>, UNLOCK_METHOD_COUNT> unlock_history{};
    bool lock_seen{false};
    uint32_t command_count{0};
    bool late_action_allowed{false};
    bool handoff_poll_seen{false};
    bool valid{false};
  };

  bool is_replayed_action_(const CryptoContext &context, const DecodedCommand &command) const;
  void record_action_(CryptoContext &context, const DecodedCommand &command);
  void fill_iv_response_();

  bool legacy_ctr_{false};

  CryptoContext active_{};
  CryptoContext pending_{};
  // Immediate predecessor retained only when pending_ was committed by a
  // state poll. The next valid encrypted frame, a fresh IV request, transport
  // boundary, slot change or reset discards it. pending_ and retired_ never
  // coexist.
  CryptoContext retired_{};

  std::array<uint8_t, 20> iv_response_{0x01, 0x00, GCM_MODE_BYTE, 0x00};

  // Exact IV used to authenticate the most recent COMMAND (before incrementing
  // the context's IV for the next command). Consumed once by encrypt_response().
  std::array<uint8_t, AES_IV_SIZE> response_iv_{};
  bool response_iv_valid_{false};

  FrameHeader header_{};
  DecodedCommand command_{};
  std::array<uint8_t, MAX_PAYLOAD> plaintext_{};
  size_t plaintext_size_{0};
};

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
