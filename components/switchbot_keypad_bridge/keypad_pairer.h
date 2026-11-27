#pragma once

// Background FreeRTOS task that drives a single keypad↔ESP linking session:
//   1. Scan for the keypad and detect its protocol family from its advert
//   2. Connect as BLE central and subscribe to its TX characteristic
//   3. Negotiate an AES-128-GCM session IV (`57 00 00 00 0F 21 03 <key_id>`)
//   4. Inject the bridge's shared_token and point the keypad's lock target at
//      the ESP's BLE address (plus enable doorbell on Vision keypads)
//   5. Disconnect

#include "nimble_compat.h"

#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>

#include "keypad_advert.h"

namespace esphome {
namespace switchbot_keypad_bridge {

class KeypadPairer {
 public:
  enum class State : uint8_t { IDLE, RUNNING, SUCCESS, FAILED };

  struct Status {
    State state{State::IDLE};
    std::string error;
    KeypadFamily family{KeypadFamily::ORIGINAL};
    bool legacy_ctr{false};  // keypad negotiated AES-CTR (only when allowed)
  };

  struct Request {
    std::string keypad_mac;              // e.g. "B0:E9:FE:AA:BB:CC"
    uint8_t key_id{0};                   // keypad communication key ID
    std::array<uint8_t, 16> key{};       // 16-byte AES-128 communication key
    std::array<uint8_t, 16> shared_token{};  // random session key to inject
    std::array<uint8_t, 6> esp_mac{};    // our BLE peripheral address
    bool allow_legacy_ctr{false};        // accept AES-CTR keypads (insecure)
  };

  // Spawns the pairing task. Returns false if a job is already running or task
  // creation failed.
  bool start(Request req);

  State state() const;

  // If the last job finished (SUCCESS or FAILED), copies its result into `out`,
  // resets the pairer back to IDLE, and returns true.
  bool consume_result(Status &out);

 private:
  void execute_(Request &req);
  void finish_success_(KeypadFamily family, bool legacy_ctr);
  void finish_failed_(const std::string &err);

  void on_notify_(const uint8_t *data, size_t length);
  bool send_command_(NimBLERemoteCharacteristic *rx,
                     const uint8_t *plaintext, size_t plaintext_len);

  mutable std::mutex mu_;
  Status status_{};
  SemaphoreHandle_t ack_sem_{nullptr};

  // Per-job state touched only by the pairing task (and on_notify_ callback).
  std::array<uint8_t, 16> key_{};
  uint8_t key_id_{0};
  std::array<uint8_t, 16> iv_{};  // 12 bytes used under GCM
  std::atomic<bool> iv_received_{false};
  std::atomic<bool> iv_rejected_mode_{false};
  std::atomic<bool> ctr_mode_{false};
  bool allow_legacy_ctr_{false};
};

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
