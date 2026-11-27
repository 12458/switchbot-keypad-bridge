#pragma once

// MAC-address string/byte conversions. Pure string handling — no NimBLE or
// ESP-IDF dependency.

#include <cstdint>
#include <string>

namespace esphome {
namespace switchbot_keypad_bridge {

// Upper-cased copy of a MAC string, for case-insensitive comparisons
// ("b0:e9:fe:…" → "B0:E9:FE:…").
std::string upper_mac(std::string mac);

// Parse "B0:E9:FE:11:22:33" (any case) into 6 big-endian bytes.
bool parse_mac_pretty(const std::string &mac, uint8_t out[6]);

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
