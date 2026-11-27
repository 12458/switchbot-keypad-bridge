#include "mac_utils.h"

#include <cstdio>

namespace esphome {
namespace switchbot_keypad_bridge {

std::string upper_mac(std::string mac) {
  for (auto &c : mac) {
    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
  }
  return mac;
}

bool parse_mac_pretty(const std::string &mac, uint8_t out[6]) {
  unsigned b[6];
  if (std::sscanf(mac.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                  &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
    return false;
  }
  for (size_t i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>(b[i]);
  return true;
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
