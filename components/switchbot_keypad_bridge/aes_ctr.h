#pragma once

// AES-128-CTR on top of PSA Crypto — the one cipher the SwitchBot keypad
// protocol uses. CTR is symmetric, so a single primitive covers both
// encryption (responses) and decryption (incoming commands).

#include <psa/crypto.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace esphome {
namespace switchbot_keypad_bridge {

// Run AES-128-CTR over `input` with an already-imported PSA key. `output`
// must hold `length` bytes (in-place operation is not supported by PSA).
// Logs and returns false on failure.
bool aes_ctr_xcrypt(psa_key_id_t key, const uint8_t iv[16],
                    const uint8_t *input, uint8_t *output, size_t length);

// One-shot variant for a raw 16-byte key, imported and destroyed around the
// call — the pairing path, where the keypad's cloud key only lives for the
// duration of a single job.
bool aes_ctr_xcrypt_raw_key(const uint8_t key[16], const uint8_t iv[16],
                            const uint8_t *input, uint8_t *output, size_t length);

// AES-128-GCM helpers for SwitchBot's post-CVE-2026-8374 protocol. SwitchBot
// carries the first two bytes of the 16-byte authentication tag in the 4-byte
// wire header and increments the 12-byte IV big-endian after each command.
bool aes_gcm_encrypt_raw_key(const uint8_t key[16], const uint8_t iv[12],
                             const uint8_t *input, uint8_t *output,
                             size_t length, uint8_t tag[16]);

// Decrypt and verify the 2-byte wire tag prefix in constant time. Zeroizes
// `output` and returns false if the cipher fails or the tag does not match.
bool aes_gcm_decrypt_verify_tag(const uint8_t key[16], const uint8_t iv[12],
                                const uint8_t *input, uint8_t *output,
                                size_t length, const uint8_t expected_tag[2]);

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
