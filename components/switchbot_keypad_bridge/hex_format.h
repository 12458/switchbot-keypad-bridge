#pragma once

// Tiny hex formatter for log lines. Self-contained on purpose: ESPHome has
// renamed and removed its string-returning format_hex_pretty() across releases,
// so depending on it breaks the build whenever ESPHome is upgraded.

#include <cstddef>
#include <cstdint>
#include <string>

namespace esphome {
namespace switchbot_keypad_bridge {

// "0F:4E:01" — uppercase hex, ':'-separated, empty string for no data.
inline std::string hex_pretty(const uint8_t *data, size_t length) {
  static constexpr char DIGITS[] = "0123456789ABCDEF";
  std::string out;
  if (data == nullptr || length == 0) {
    return out;
  }
  out.reserve(length * 3 - 1);
  for (size_t i = 0; i < length; ++i) {
    if (i != 0) {
      out.push_back(':');
    }
    out.push_back(DIGITS[data[i] >> 4]);
    out.push_back(DIGITS[data[i] & 0x0F]);
  }
  return out;
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
