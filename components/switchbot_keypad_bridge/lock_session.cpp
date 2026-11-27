#include "lock_session.h"

#include <cstring>

#include <esp_random.h>

#include "esphome/core/log.h"
#include "aes_gcm.h"
#include "hex_format.h"

namespace esphome {
namespace switchbot_keypad_bridge {

namespace {

const char *const TAG = "switchbot_keypad_bridge.session";

// Encrypted protocol framing.
constexpr uint8_t PROTOCOL_MAGIC = 0x57;
constexpr uint8_t VISION_KEY_SLOT = 0xC6;

// Session IV negotiation. Most keypads send this after connect; some reconnect
// and continue with the IV they already have.
// Shape: 57 00 00 00 0F 21 03 <key_id>
constexpr size_t SESSION_IV_REQ_MIN = 8;

constexpr size_t IV_RESPONSE_HEADER = 4;  // iv_response_ prefix before the IV bytes
constexpr size_t IV_RESPONSE_PAD_OFFSET = IV_RESPONSE_HEADER + LockSession::GCM_IV_SIZE;

}  // namespace

void LockSession::reset() {
  this->active_ = CryptoContext{};
  this->pending_ = CryptoContext{};
  this->retired_ = CryptoContext{};
  this->reset_transport();
}

void LockSession::reset_transport() {
  this->clear_transient_();
  this->retired_ = CryptoContext{};
  this->active_.late_action_allowed = false;
  this->active_.handoff_poll_seen = false;
}

void LockSession::clear_transient_() {
  this->plaintext_size_ = 0;
  this->header_ = FrameHeader{};
  this->command_ = DecodedCommand{};
  this->response_iv_valid_ = false;
}

LockSession::Action LockSession::process_frame(const std::string &frame) {
  // Never expose stale decoded bytes or a stale response IV after a dropped
  // frame. The bridge reads the plaintext after COMMAND.
  this->clear_transient_();

  ESP_LOGV(TAG, "RX WIRE %zu bytes: %s", frame.size(),
           hex_pretty(reinterpret_cast<const uint8_t *>(frame.data()), frame.size()).c_str());

  if (this->is_iv_request_(frame)) {
    // The IV request advertises which key_id the keypad will use for the
    // rest of the session (`57 00 00 00 0F 21 03 <key_id>`). Adapt to it —
    // Original/Touch uses 0x88, Vision/Vision Pro uses 0xC6.
    const uint8_t requested_slot = static_cast<uint8_t>(frame[7]);
    if (this->expected_slot_ != 0x00 && requested_slot != this->expected_slot_) {
      ESP_LOGW(TAG, "Ignoring IV request for unexpected slot 0x%02X", requested_slot);
      return Action::NONE;
    }
    if (requested_slot != this->slot_id_) {
      ESP_LOGI(TAG, "Token slot: 0x%02X", requested_slot);
      // Crypto contexts are not bound to the key_id byte carried outside the
      // ciphertext. Treat a slot change as a hard session boundary so neither
      // an active, pending nor retired IV can be relabelled for the new slot.
      this->active_ = CryptoContext{};
      this->pending_ = CryptoContext{};
      this->retired_ = CryptoContext{};
      this->slot_id_ = requested_slot;
    }
    ESP_LOGD(TAG, "IV request (AES-128-GCM)");
    // Do not overwrite active_ yet. Vision-family keypads can send a delayed
    // state poll from the previous generation after requesting the next IV.
    this->ensure_pending_iv_();
    return Action::SEND_IV;
  }

  if (frame.size() <= HEADER_LEN ||
      static_cast<uint8_t>(frame[0]) != PROTOCOL_MAGIC) {
    ESP_LOGD(TAG, "Ignoring non-protocol frame (size=%zu)", frame.size());
    return Action::NONE;
  }

  this->header_ = FrameHeader{static_cast<uint8_t>(frame[1]), static_cast<uint8_t>(frame[2]),
                              static_cast<uint8_t>(frame[3])};

  if (this->header_.key_id != this->slot_id_) {
    ESP_LOGD(TAG, "Ignoring frame with unexpected key_id=0x%02X", this->header_.key_id);
    return Action::NONE;
  }

  if (!this->has_key_) {
    ESP_LOGW(TAG, "Dropping encrypted frame: AES key not set");
    return Action::NONE;
  }

  // Refuse encrypted frames before any IV has been negotiated for this key.
  if (!this->active_.valid && !this->pending_.valid) {
    ESP_LOGW(TAG, "Dropping encrypted frame: no IV negotiated");
    return Action::NONE;
  }

  const size_t ct_len = frame.size() - HEADER_LEN;
  if (ct_len > MAX_PAYLOAD) {
    ESP_LOGW(TAG, "Dropping frame with invalid payload length: %zu", ct_len);
    this->retired_ = CryptoContext{};
    return Action::NONE;
  }

  const uint8_t *ciphertext = reinterpret_cast<const uint8_t *>(frame.data() + HEADER_LEN);
  const uint8_t wire_tag[2] = {this->header_.tag_a, this->header_.tag_b};

  // Under AES-128-GCM, bytes 2..3 carry the truncated 2-byte tag rather than
  // IV[0..1]. Try each valid generation in priority order (pending -> active
  // -> retired), preferring a candidate that both verifies its GCM tag and
  // decodes to a supported command so a 1-in-65,536 accidental 2-byte tag hit
  // on another generation cannot mask a genuine frame.
  enum class MatchSlot { NONE, PENDING, ACTIVE, RETIRED };
  MatchSlot matched = MatchSlot::NONE;
  uint8_t plaintext[MAX_PAYLOAD]{};
  DecodedCommand decoded{};

  auto try_context = [&](MatchSlot slot, const CryptoContext &ctx) -> bool {
    if (!ctx.valid || ctx.command_count >= MAX_COMMANDS_PER_IV) {
      return false;
    }
    uint8_t candidate_pt[MAX_PAYLOAD]{};
    if (!aes_gcm_decrypt_verify_tag(this->aes_key_.data(), ctx.iv.data(),
                                    ciphertext, candidate_pt, ct_len, wire_tag)) {
      return false;
    }
    const DecodedCommand candidate_cmd = decode_lock_command(candidate_pt, ct_len);
    if (candidate_cmd.type != CommandType::UNKNOWN) {
      matched = slot;
      std::memcpy(plaintext, candidate_pt, ct_len);
      decoded = candidate_cmd;
      return true;  // unambiguous match
    }
    if (matched == MatchSlot::NONE) {
      matched = slot;
      std::memcpy(plaintext, candidate_pt, ct_len);
      decoded = candidate_cmd;
    }
    return false;
  };

  if (!try_context(MatchSlot::PENDING, this->pending_)) {
    if (!try_context(MatchSlot::ACTIVE, this->active_)) {
      try_context(MatchSlot::RETIRED, this->retired_);
    }
  }

  if (matched == MatchSlot::NONE) {
    // SwitchBot's wire tag is only 16 bits, so a failed tag check must
    // immediately invalidate all live IVs rather than allowing repeated
    // guesses against the same nonce.
    ESP_LOGW(TAG, "GCM tag verification failed; resetting session");
    this->reset();
    return Action::AUTH_FAILED;
  }

  const bool uses_pending = matched == MatchSlot::PENDING;
  const bool uses_active = matched == MatchSlot::ACTIVE;
  const bool uses_retired = matched == MatchSlot::RETIRED;

  // After pending_ was promoted by a poll, retired_ is eligible for exactly
  // the next valid encrypted frame. Seeing the current generation first is a
  // deterministic proof that the predecessor hand-off has ended.
  if (uses_active && this->retired_.valid) {
    ESP_LOGV(TAG, "Current IV observed; closing predecessor hand-off");
    this->retired_ = CryptoContext{};
  }
  CryptoContext &context = uses_pending ? this->pending_
                           : uses_active ? this->active_
                                         : this->retired_;

  ESP_LOGD(TAG, "RX %s", hex_pretty(plaintext, ct_len).c_str());

  this->command_ = decoded;

  // Fast Unlock on Vision periodically rotates the IV while an action can
  // already be in flight under the predecessor: a credential UNLOCK, or a
  // LOCK from the keypad's lock button. Admit one such action before or
  // immediately after a state poll promotes pending_.
  const bool uses_predecessor =
      uses_retired || (uses_active && this->pending_.valid);
  const bool has_known_unlock_method = unlock_method_index(this->command_.method) >= 0;
  const bool is_late_action =
      (this->command_.type == CommandType::UNLOCK && has_known_unlock_method) ||
      this->command_.type == CommandType::LOCK;

  // While pending_ is uncommitted, tolerate one already-in-flight poll under
  // active_. A second such poll proves the overlap has advanced without an
  // unlock and deterministically closes the allowance.
  if (uses_active && this->pending_.valid &&
      this->command_.type == CommandType::STATE_POLL &&
      context.late_action_allowed) {
    if (context.handoff_poll_seen) {
      context.late_action_allowed = false;
      ESP_LOGV(TAG, "Second predecessor poll closed hand-off allowance");
    } else {
      context.handoff_poll_seen = true;
    }
  }

  if (uses_predecessor && this->command_.type != CommandType::STATE_POLL) {
    // The first non-poll predecessor attempt always consumes the capability,
    // even when its command makes the frame inadmissible.
    const bool accept_late_action = is_late_action && context.late_action_allowed;
    context.late_action_allowed = false;
    if (!accept_late_action) {
      ESP_LOGW(TAG, "Dropping non-poll frame under superseded IV");
      this->command_ = DecodedCommand{};
      if (uses_retired) {
        this->retired_ = CryptoContext{};
      }
      return Action::NONE;
    }
  }

  if (this->command_.type == CommandType::UNKNOWN) {
    ESP_LOGW(TAG, "Dropping unsupported keypad command");
    if (uses_pending) {
      // Even an unsupported attempt under the new IV closes the older action
      // window. Do not execute or promote it, and do not leave a predecessor
      // capability open after seeing traffic from the next generation.
      this->active_.late_action_allowed = false;
      this->active_.handoff_poll_seen = false;
    }
    if (uses_retired) {
      this->retired_ = CryptoContext{};
    }
    return Action::NONE;
  }

  if (uses_predecessor &&
      (this->command_.type == CommandType::LOCK || this->command_.type == CommandType::UNLOCK)) {
    context.late_action_allowed = false;
    ESP_LOGI(TAG, "Accepted one late action under predecessor IV");
  }

  std::memcpy(this->plaintext_.data(), plaintext, ct_len);
  this->plaintext_size_ = ct_len;

  // Snapshot the IV used to authenticate this command so the response uses the
  // same IV (matching SwitchBot's GCM exchange), then increment the context's
  // 12-byte IV big-endian by +1 so the accepted command can never be replayed.
  this->response_iv_ = context.iv;
  this->response_iv_valid_ = true;
  increment_gcm_iv(context.iv);
  ++context.command_count;

  if (uses_pending) {
    // Only a poll can race an older credential action. Any other supported
    // command under pending_ commits the new generation outright.
    const bool retain_predecessor =
        this->command_.type == CommandType::STATE_POLL && this->active_.valid &&
        this->active_.late_action_allowed;
    this->retired_ = retain_predecessor ? this->active_ : CryptoContext{};
    this->active_ = this->pending_;
    this->active_.late_action_allowed = false;
    this->active_.handoff_poll_seen = false;
    this->pending_ = CryptoContext{};
    ESP_LOGV(TAG, "Pending IV promoted");
  } else if (uses_retired) {
    // response_iv_ already snapshots the matching IV, so the one-frame
    // predecessor can be destroyed before the bridge sends its ACK.
    this->retired_ = CryptoContext{};
  } else if (this->pending_.valid) {
    ESP_LOGD(TAG, "Accepted delayed frame under active predecessor IV");
  }

  return Action::COMMAND;
}

bool LockSession::is_iv_request_(const std::string &frame) const {
  return frame.size() >= SESSION_IV_REQ_MIN &&
         static_cast<uint8_t>(frame[0]) == PROTOCOL_MAGIC &&
         static_cast<uint8_t>(frame[1]) == 0x00 &&
         static_cast<uint8_t>(frame[2]) == 0x00 &&
         static_cast<uint8_t>(frame[3]) == 0x00 &&
         static_cast<uint8_t>(frame[4]) == 0x0F &&
         static_cast<uint8_t>(frame[5]) == 0x21 &&
         static_cast<uint8_t>(frame[6]) == 0x03;
}

size_t LockSession::encrypt_response(const FrameHeader &header, const uint8_t *plaintext,
                                     size_t length, uint8_t out[MAX_PACKET]) {
  if (!this->has_key_) {
    ESP_LOGE(TAG, "Cannot encrypt response: AES key not set");
    return 0;
  }
  if (length > MAX_PAYLOAD) {
    ESP_LOGE(TAG, "Response payload too large (%zu > %zu)", length, MAX_PAYLOAD);
    return 0;
  }
  if (!this->response_iv_valid_) {
    ESP_LOGE(TAG, "Cannot encrypt response: no matching RX IV context");
    return 0;
  }
  out[0] = 0x01;
  out[1] = header.key_id;
  if (length == 0) {
    out[2] = header.tag_a;
    out[3] = header.tag_b;
    this->response_iv_valid_ = false;
    return HEADER_LEN;
  }
  uint8_t tag[16]{};
  if (!aes_gcm_encrypt_raw_key(this->aes_key_.data(), this->response_iv_.data(),
                               plaintext, out + HEADER_LEN, length, tag)) {
    return 0;
  }
  out[2] = tag[0];
  out[3] = tag[1];
  this->response_iv_valid_ = false;
  return HEADER_LEN + length;
}

void LockSession::ensure_pending_iv_() {
  // The request carries no transaction identifier. Until a frame proves that
  // the keypad adopted pending_, same-slot requests are retries of the same
  // negotiation and must receive the same IV. Replacing it here strands a
  // command already encrypted with the previously advertised IV (#19).
  if (this->pending_.valid) {
    this->iv_response_[2] = GCM_MODE_BYTE;
    std::memcpy(this->iv_response_.data() + IV_RESPONSE_HEADER,
                this->pending_.iv.data(), GCM_IV_SIZE);
    std::memset(this->iv_response_.data() + IV_RESPONSE_PAD_OFFSET, 0, 4);
    ESP_LOGV(TAG, "Reusing pending IV: %s",
             hex_pretty(this->pending_.iv.data(), GCM_IV_SIZE).c_str());
    return;
  }

  // A fresh request starts the next hand-off. The previously retired context
  // is now more than one generation old and must not overlap the new pending
  // IV. Arm a one-shot late-action allowance on the current active context;
  // retries above deliberately neither replace pending_ nor alter this state.
  this->retired_ = CryptoContext{};
  if (this->active_.valid && this->slot_id_ == VISION_KEY_SLOT) {
    this->active_.late_action_allowed = true;
    this->active_.handoff_poll_seen = false;
  } else if (this->active_.valid) {
    this->active_.late_action_allowed = false;
    this->active_.handoff_poll_seen = false;
  }

  this->pending_ = CryptoContext{};
  auto fill_iv = [this]() {
    for (size_t i = 0; i < GCM_IV_SIZE; i += 4) {
      const uint32_t value = esp_random();
      std::memcpy(this->pending_.iv.data() + i, &value, 4);
    }
  };
  fill_iv();

  // Avoid an identical active/pending IV pair even with a stuck RNG.
  size_t retries = 0;
  while (this->active_.valid && this->pending_.iv == this->active_.iv && retries++ < 4) {
    fill_iv();
  }
  if (this->active_.valid && this->pending_.iv == this->active_.iv) {
    this->pending_.iv[GCM_IV_SIZE - 1] ^= 0x01;
  }
  this->pending_.valid = true;
  this->iv_response_[0] = 0x01;
  this->iv_response_[1] = 0x00;
  this->iv_response_[2] = GCM_MODE_BYTE;
  this->iv_response_[3] = 0x00;
  std::memcpy(this->iv_response_.data() + IV_RESPONSE_HEADER,
              this->pending_.iv.data(), GCM_IV_SIZE);
  std::memset(this->iv_response_.data() + IV_RESPONSE_PAD_OFFSET, 0, 4);
  ESP_LOGV(TAG, "Pending IV: %s",
           hex_pretty(this->pending_.iv.data(), GCM_IV_SIZE).c_str());
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
