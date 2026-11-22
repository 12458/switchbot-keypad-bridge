#pragma once

#include <psa/crypto.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <mutex>
#include <vector>

#include "esphome/components/button/button.h"
#include "esphome/components/event/event.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"
#include "esphome/core/automation.h"
#include "esphome/core/component.h"
#include "esphome/core/defines.h"
#include "esphome/core/helpers.h"
#include "esphome/core/preferences.h"

#include "keypad_advert.h"
#include "keypad_state.h"
#include "lock_protocol.h"
#include "lock_session.h"
#include "nimble_compat.h"
#include "keypad_pairer.h"

namespace esphome {
namespace switchbot_keypad_bridge {

// Upper bound (including the trailing NUL) on the persisted keypad name.
constexpr size_t KEYPAD_NAME_MAX = 48;

// The protocol layers live next door: lock_protocol.h decodes plaintext
// frames, lock_session.h owns the encrypted-session state machine (IV,
// anti-replay, transport crypto). This component is the NimBLE transport
// and the ESPHome-facing business logic on top of them.

// ── Concurrency model ───────────────────────────────────────────────────────
// Three execution contexts touch this component. The rule of thumb: only the
// main task acts; every other context hands data over and returns.
//
//   1. ESPHome main task — setup()/loop() and everything they call. The only
//      context that publishes entities, writes NVS, or mutates session and
//      battery-scan state.
//   2. NimBLE host task — server/characteristic callbacks and the battery
//      scan callback. They only enqueue: connect/disconnect/RX frames into
//      rx_queue_, keypad battery adverts into the keypad_battery_advert_* fields — both
//      under rx_mutex_, both drained by loop().
//   3. Pairing FreeRTOS task ("kp-pair") — owned by KeypadPairer, which
//      exposes progress snapshots under its own mutex. loop() starts the job
//      and observes completion via poll_pairing_().
class SwitchbotKeypadBridge : public Component {
  SUB_TEXT_SENSOR(keypad)
  SUB_SENSOR(keypad_battery_level)

 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  void set_keypad_event(event::Event *ev) { this->keypad_event_ = ev; }
  // Keypad credentials from ESPHome secrets (the keypad's own communication
  // key, as issued by SwitchBot). Used to link the keypad automatically.
  void set_keypad_mac(const std::string &mac) { this->keypad_mac_ = mac; }
  void set_keypad_key_id(uint8_t key_id) { this->keypad_key_id_ = key_id; }
  void set_keypad_key(const std::array<uint8_t, 16> &key) { this->keypad_key_ = key; }
  void set_battery_scan_interval(uint32_t ms) { this->battery_scan_interval_ms_ = ms; }
  void set_rearm_after(uint32_t ms) { this->keypad_state_.set_rearm_after(ms); }
  // How long the session IV stays valid after the keypad disconnects. 0 keeps
  // it until the keypad asks for the next one (the previous behaviour).
  void set_iv_expire_after(uint32_t ms) { this->iv_expire_after_ms_ = ms; }

  // Report LOCKED on the next keypad poll, without publishing a Lock event. Safe to call from local ESPHome automations.
  void rearm();

  bool is_pairing_active() const {
    return this->pairer_.state() == KeypadPairer::State::RUNNING;
  }

  // Forgets the linked keypad, rotates the shared key in place and links the
  // keypad again from the configured credentials — no reboot. Invoked by
  // ResetButton.
  void reset_pairing();

  void add_on_lock_callback(std::function<void()> &&callback) {
    this->on_lock_callbacks_.add(std::move(callback));
  }
  void add_on_unlock_callback(std::function<void(std::string, int)> &&callback) {
    this->on_unlock_callbacks_.add(std::move(callback));
  }
  void add_on_doorbell_callback(std::function<void()> &&callback) {
    this->on_doorbell_callbacks_.add(std::move(callback));
  }

 protected:
  class ServerCallbacks;
  class RxCharCallbacks;
  class BatteryScanCallbacks;
  friend class ServerCallbacks;
  friend class RxCharCallbacks;
  friend class BatteryScanCallbacks;

  // Identity of the linked keypad, persisted to NVS at pairing time so the
  // battery scan can match its advertisement after a reboot. `valid == 0`
  // for keypads linked before this field existed — the scan then learns the
  // MAC from the first recognised keypad advert and persists it.
  struct KeypadInfo {
    uint8_t mac[6]{};   // big-endian, as printed
    uint8_t family{0};  // KeypadFamily
    uint8_t valid{0};
  };

  // ----- Configuration / setup -----------------------------------------------

  // Generates a fresh AES-128 session key into shared_key_ and persists it
  // to NVS — the one place keys are created (first boot and reset_pairing()).
  void create_shared_key_();
  // (Re-)imports shared_key_ into the PSA crypto slot, replacing any handle
  // imported earlier. Lets reset_pairing() re-key the live session without a reboot.
  bool import_aes_key_();

  bool prepare_keys_();
  bool prepare_ble_();

  // ----- BLE write handling --------------------------------------------------

  // Validation, decryption and decoding live in LockSession; the bridge
  // dispatches the resulting Action and owns the business logic.
  void on_rx_frame_(const std::string &frame);

  void handle_command_(const FrameHeader &header, const DecodedCommand &command);
  void handle_state_poll_(const FrameHeader &header);
  void update_rearm_timer_();
  // Builds the keypad-family reply for a command.
  void send_local_response_(const FrameHeader &header, const DecodedCommand &command);

  // ----- Transport helpers ---------------------------------------------------

  void send_ack_(const FrameHeader &header);
  void send_encrypted_response_(const FrameHeader &header, const uint8_t *plaintext, size_t length);
  void notify_(const uint8_t *data, size_t length);

  // ----- Eventing ------------------------------------------------------------

  void publish_lock_();
  void publish_unlock_(UnlockMethod method, int index);
  void publish_doorbell_();

  // ----- Battery refresh (advertisement scan) --------------------------------

  // The keypad battery level is read from its BLE advertisement.
  // A short active scan can refresh both sensors and closes early once every
  // configured target has been seen.
  void maybe_start_battery_scan_();
  void maybe_finish_battery_scan_();
  void stop_battery_scan_();
  void apply_pending_keypad_battery_();
  // Runs on the NimBLE host task — parses the advert and queues the result.
  void handle_battery_advert_(const NimBLEAdvertisedDevice *adv);

  // ----- Battery helpers -----------------------------------------------------

  bool background_ble_busy_() const;
  void save_and_sync_(ESPPreferenceObject &pref, const KeypadInfo *value);
  void publish_text_or_unlinked_(text_sensor::TextSensor *sensor, const char *value);
  void publish_battery_if_changed_(sensor::Sensor *sensor, int value, int &last, const char *label);
  void reset_battery_sensor_(sensor::Sensor *sensor, int &last);

  // ----- BLE handles ---------------------------------------------------------

  NimBLEServer *server_{nullptr};
  NimBLECharacteristic *tx_characteristic_{nullptr};

  // ----- Who may talk to the emulated lock -----------------------------------
  // Only the paired keypad's address is admitted, and only one connection at a
  // time. Written and read from the NimBLE host task, hence atomic.
  static constexpr uint16_t NO_CONNECTION = 0xFFFF;
  std::atomic<uint16_t> admitted_conn_{NO_CONNECTION};
  bool admit_connection_(NimBLEServer *server, const NimBLEConnInfo &info);
  bool is_admitted_(const NimBLEConnInfo &info) const;
  void release_connection_(const NimBLEConnInfo &info);

  // After the keypad disconnects its IV is dropped once this much time has
  // passed with no reconnect: the keypad asks for a fresh IV on every
  // connection, so an IV that outlives its connection only helps an attacker.
  uint32_t iv_expire_after_ms_{5000};
  bool iv_expire_pending_{false};
  uint32_t iv_expire_at_{0};
  void update_iv_expiry_();
  void sync_expected_slot_(KeypadFamily family, bool known);

  // ----- Thread-safe event queueing from NimBLE callbacks --------------------

  struct QueuedEvent {
    enum Type { CONNECT, DISCONNECT, RX } type;
    std::string frame;
  };

  std::mutex rx_mutex_;
  std::vector<QueuedEvent> rx_queue_;

  void push_connect_();
  void push_disconnect_();
  void push_rx_(const std::string &frame);

  // ----- Keypad linking (from the configured credentials) --------------------

  KeypadPairer pairer_{};
  std::string keypad_mac_;
  uint8_t keypad_key_id_{0};
  std::array<uint8_t, 16> keypad_key_{};
  std::string pair_job_id_;
  uint32_t next_pair_attempt_at_{0};

  // Start a link job when no keypad is linked and the retry delay elapsed.
  void maybe_start_pairing_();
  // Observe a finished job from loop().
  void poll_pairing_();
  void apply_pending_pairing_();

  // poll_pairing_() copies the completed job into these pending fields, then
  // the apply block publishes entities and writes NVS in one place.
  std::atomic<bool> pending_pair_apply_{false};
  std::string pending_keypad_name_;
  std::string pending_keypad_mac_;
  KeypadFamily pending_keypad_family_{KeypadFamily::ORIGINAL};

  // ----- ESPHome wiring ------------------------------------------------------

  event::Event *keypad_event_{nullptr};
  CallbackManager<void()> on_lock_callbacks_{};
  CallbackManager<void(std::string, int)> on_unlock_callbacks_{};
  CallbackManager<void()> on_doorbell_callbacks_{};

  // ----- User configuration --------------------------------------------------

  // 16-byte AES-128 session key. Generated on first boot, persisted in
  // NVS, rotated by reset_pairing(). Never part of the YAML config.
  std::array<uint8_t, 16> shared_key_{};
  ESPPreferenceObject shared_key_pref_;
  ESPPreferenceObject keypad_name_pref_;

  // ----- Runtime state -------------------------------------------------------

  // PSA AES-CTR key handle. Imported once at setup so the per-frame crypto
  // path does not pay the cost (or risk the failure) of re-importing it.
  psa_key_id_t aes_key_handle_{PSA_KEY_ID_NULL};
  KeypadState keypad_state_{};

  // Keypad encrypted-session state (token slot, IV, anti-replay, transport
  // crypto). The IV may survive BLE reconnects when the keypad continues the
  // same logical session. Only ever touched from the main task.
  LockSession session_{};

  // ----- Keypad battery state --------------------------------------------------

  ESPPreferenceObject keypad_info_pref_;
  KeypadInfo keypad_info_{};
  bool keypad_paired_{false};

  uint32_t battery_scan_interval_ms_{15 * 60 * 1000};
  uint32_t next_battery_scan_at_{0};  // millis() deadline for the next scan
  // Written by loop(), read by the NimBLE scan callback as its "is this our
  // scan window?" gate — hence atomic.
  std::atomic<bool> battery_scan_active_{false};
  BatteryScanCallbacks *battery_scan_callbacks_{nullptr};
  std::atomic<bool> battery_scan_wants_keypad_{false};
  std::atomic<bool> keypad_battery_scan_found_{false};
  std::atomic<bool> battery_scan_keypad_known_{false};
  uint8_t battery_scan_keypad_mac_[6]{};
  uint8_t battery_scan_keypad_family_{0};
  int last_keypad_battery_{-1};  // last published value; -1 = nothing published yet

  // Latest advert parsed by the NimBLE scan callback, handed to loop()
  // under rx_mutex_ (same pattern as the RX queue).
  bool keypad_battery_advert_pending_{false};
  int keypad_battery_advert_value_{-1};
  uint8_t keypad_battery_advert_mac_[6]{};
  uint8_t keypad_battery_advert_family_{0};
};

// Home Assistant reset button: forgets the keypad, rotates the shared key
// and links the keypad again — all without a reboot.
class ResetButton : public button::Button, public Parented<SwitchbotKeypadBridge> {
 protected:
  void press_action() override;
};

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
