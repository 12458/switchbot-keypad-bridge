#pragma once

// AES-128-GCM helpers for SwitchBot's post-CVE-2026-8374 BLE protocol.
// SwitchBot carries the first two bytes of the 16-byte authentication tag in
// the 4-byte wire header and increments the 12-byte IV big-endian after each
// encrypted command exchange.

#include <array>
#include <cstddef>
#include <cstdint>

namespace esphome {
namespace switchbot_keypad_bridge {

// Encrypt `input` with AES-128-GCM and output the full 16-byte tag so callers
// can place `tag[0..1]` in the 4-byte SwitchBot wire header.
bool aes_gcm_encrypt_raw_key(const uint8_t key[16], const uint8_t iv[12],
                             const uint8_t *input, uint8_t *output,
                             size_t length, uint8_t tag[16]);

// Decrypt and verify the 2-byte wire tag prefix in constant time. Zeroizes
// `output` and returns false if the cipher fails or the tag does not match.
bool aes_gcm_decrypt_verify_tag(const uint8_t key[16], const uint8_t iv[12],
                                const uint8_t *input, uint8_t *output,
                                size_t length, const uint8_t expected_tag[2]);

// Legacy AES-128-CTR (pre-CVE-2026-8374 keypad firmware). CTR is symmetric, so
// one primitive covers both directions. It provides NO authentication; it is
// only compiled into the protocol path when `allow_legacy_ctr` is enabled.
bool aes_ctr_xcrypt_raw_key(const uint8_t key[16], const uint8_t iv[16],
                            const uint8_t *input, uint8_t *output, size_t length);

// Increment a 12-byte AES-GCM IV by 1 (big-endian carry).
inline void increment_gcm_iv(std::array<uint8_t, 12> &iv) {
  for (int i = static_cast<int>(iv.size()) - 1; i >= 0; --i) {
    if (++iv[static_cast<size_t>(i)] != 0) {
      break;
    }
  }
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
