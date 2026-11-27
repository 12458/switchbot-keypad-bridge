#include "switchbot_keypad_bridge.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

#include <esp_mac.h>
#include <esp_random.h>

#include "esphome/core/hal.h"
#include "esphome/core/log.h"
#include "ble_utils.h"
#include "hex_format.h"
#include "keypad_advert.h"
#include "mac_utils.h"

namespace esphome {
namespace switchbot_keypad_bridge {

namespace {

const char *const TAG = "switchbot_keypad_bridge";

// SwitchBot's OUI. Applied to the chip's factory MAC at boot so the bridge
// advertises within SwitchBot's address range — the Keypad Vision filters
// scan results on this prefix.
constexpr uint8_t SPOOFED_OUI[3] = {0xB0, 0xE9, 0xFE};

// Manufacturer-specific advertising blob published by the genuine lock.
constexpr uint8_t ADVERTISING_MFG_DATA[] = {0x27, 0x09, 0x00, 0x10,
                                            0xA5, 0xB8, 0x00, 0x00, 0x00};

// Encrypted response payloads sent back to the keypad on lock/unlock.
constexpr uint8_t RESPONSE_LOCK[5]   = {0x90, 0x0A, 0x7F, 0x7F, 0x00};
constexpr uint8_t RESPONSE_UNLOCK[5] = {0x98, 0x08, 0x7F, 0x7F, 0x00};

// Trailing 13 bytes appended to the lock-state byte when answering a state poll.
constexpr uint8_t STATE_PAYLOAD_TAIL[13] = {0x08, 0x08, 0x41, 0x00, 0x00, 0x00, 0x00,
                                            0x80, 0xF2, 0xFB, 0x00, 0x00, 0x00};

// Battery advert scan: one short active window per interval.
constexpr uint32_t BATTERY_SCAN_DURATION_MS = 5000;
constexpr uint32_t BATTERY_SCAN_RETRY_MS    = 30000;

// Keypad linking: first attempt shortly after boot, then a retry once a minute
// while unlinked so the keypad can be put into pairing mode at leisure.
constexpr uint32_t PAIR_FIRST_ATTEMPT_MS = 8000;
constexpr uint32_t PAIR_RETRY_MS         = 60000;

// Exponential backoff after GCM tag verification failures (2s -> 4s -> ... -> 60s).
constexpr uint32_t AUTH_BACKOFF_BASE_MS  = 2000;
constexpr uint32_t AUTH_BACKOFF_MAX_MS   = 60000;
constexpr uint8_t  AUTH_BACKOFF_MAX_SHIFT = 5;

}  // namespace

// ---------------------------------------------------------------------------
// NimBLE callback bridges
// ---------------------------------------------------------------------------

class SwitchbotKeypadBridge::ServerCallbacks : public NimBLEServerCallbacks {
 public:
  explicit ServerCallbacks(SwitchbotKeypadBridge *parent) : parent_(parent) {}

  void onConnect(NimBLEServer *server, NimBLEConnInfo &info) override {
    if (!this->parent_->admit_connection_(server, info)) {
      return;  // refused and being disconnected; the keypad never sees an event
    }
    this->parent_->push_connect_();
  }

  void onDisconnect(NimBLEServer *server, NimBLEConnInfo &info, int reason) override {
    if (this->parent_->is_admitted_(info)) {
      this->parent_->release_connection_(info);
      this->parent_->push_disconnect_();
    } else {
      // A refused connection ended; advertising stopped when it connected.
      NimBLEDevice::startAdvertising();
    }
  }

 private:
  SwitchbotKeypadBridge *parent_;
};

class SwitchbotKeypadBridge::RxCharCallbacks : public NimBLECharacteristicCallbacks {
 public:
  explicit RxCharCallbacks(SwitchbotKeypadBridge *parent) : parent_(parent) {}

  void onWrite(NimBLECharacteristic *characteristic, NimBLEConnInfo &info) override {
    if (!this->parent_->is_admitted_(info)) {
      return;  // not the admitted connection
    }
    const std::string value = characteristic->getValue();
    if (value.empty())
      return;
    this->parent_->push_rx_(value);
  }

 private:
  SwitchbotKeypadBridge *parent_;
};

class SwitchbotKeypadBridge::BatteryScanCallbacks : public NimBLEScanCallbacks {
 public:
  explicit BatteryScanCallbacks(SwitchbotKeypadBridge *parent) : parent_(parent) {}

  void onResult(const NimBLEAdvertisedDevice *adv) override {
    this->parent_->handle_battery_advert_(adv);
  }

 private:
  SwitchbotKeypadBridge *parent_;
};

// ---------------------------------------------------------------------------
// Thread-safe event queueing
// ---------------------------------------------------------------------------

bool SwitchbotKeypadBridge::admit_connection_(NimBLEServer *server, const NimBLEConnInfo &info) {
  // Only the paired keypad. A determined attacker can spoof an address, so
  // this stops casual attempts only; GCM tag verification and backoff do the rest.
  const std::string peer = upper_mac(info.getIdAddress().toString());
  if (this->auth_backoff_active_.load(std::memory_order_acquire)) {
    ESP_LOGW(TAG, "Refusing connection from %s (auth backoff active)", peer.c_str());
    server->disconnect(info);
    return false;
  }
  const bool known_peer = peer == upper_mac(this->keypad_mac_);
  uint16_t expected = NO_CONNECTION;
  const bool free_slot =
      this->admitted_conn_.compare_exchange_strong(expected, info.getConnHandle());
  if (known_peer && free_slot) {
    return true;
  }
  if (free_slot) {
    this->admitted_conn_.store(NO_CONNECTION);  // we took it only to test it
  }
  ESP_LOGW(TAG, "Refusing connection from %s (%s)", peer.c_str(),
           known_peer ? "another connection is active" : "not the paired keypad");
  server->disconnect(info);
  return false;
}

bool SwitchbotKeypadBridge::is_admitted_(const NimBLEConnInfo &info) const {
  return this->admitted_conn_.load() == info.getConnHandle();
}

void SwitchbotKeypadBridge::release_connection_(const NimBLEConnInfo &info) {
  uint16_t expected = info.getConnHandle();
  this->admitted_conn_.compare_exchange_strong(expected, NO_CONNECTION);
}

void SwitchbotKeypadBridge::disconnect_admitted_() {
  const uint16_t handle = this->admitted_conn_.load();
  if (this->server_ != nullptr && handle != NO_CONNECTION) {
    this->server_->disconnect(handle);
  }
}

void SwitchbotKeypadBridge::handle_auth_failure_() {
  if (this->auth_failure_streak_ < 0xFF) {
    ++this->auth_failure_streak_;
  }
  const uint8_t shift =
      (this->auth_failure_streak_ > 1)
          ? static_cast<uint8_t>((this->auth_failure_streak_ - 1) > AUTH_BACKOFF_MAX_SHIFT
                                     ? AUTH_BACKOFF_MAX_SHIFT
                                     : (this->auth_failure_streak_ - 1))
          : 0;
  uint32_t backoff_ms = AUTH_BACKOFF_BASE_MS << shift;
  if (backoff_ms > AUTH_BACKOFF_MAX_MS) {
    backoff_ms = AUTH_BACKOFF_MAX_MS;
  }
  this->auth_backoff_until_ = millis() + backoff_ms;
  this->auth_backoff_active_.store(true, std::memory_order_release);
  this->iv_expire_pending_ = false;
  ESP_LOGW(TAG, "GCM authentication failed (streak=%u); disconnecting peer and backing off %us",
           static_cast<unsigned>(this->auth_failure_streak_),
           static_cast<unsigned>(backoff_ms / 1000));
  this->disconnect_admitted_();
}

void SwitchbotKeypadBridge::update_auth_backoff_() {
  if (!this->auth_backoff_active_.load(std::memory_order_acquire) ||
      static_cast<int32_t>(millis() - this->auth_backoff_until_) < 0) {
    return;
  }
  this->auth_backoff_active_.store(false, std::memory_order_release);
  ESP_LOGI(TAG, "Auth failure backoff elapsed");
}

void SwitchbotKeypadBridge::sync_expected_slot_(KeypadFamily family, bool known) {
  if (!known) {
    this->session_.set_expected_slot(0x00);
    return;
  }
  this->session_.set_expected_slot(family == KeypadFamily::VISION ? 0xC6 : 0x88);
}

void SwitchbotKeypadBridge::update_iv_expiry_() {
  if (!this->iv_expire_pending_ ||
      static_cast<int32_t>(millis() - this->iv_expire_at_) < 0) {
    return;
  }
  this->iv_expire_pending_ = false;
  this->session_.reset();
  ESP_LOGI(TAG, "Session IV discarded (%us after disconnect)",
           static_cast<unsigned>(this->iv_expire_after_ms_ / 1000));
}

void SwitchbotKeypadBridge::push_connect_() {
  std::lock_guard<std::mutex> lk(this->rx_mutex_);
  this->rx_queue_.push_back({QueuedEvent::CONNECT, ""});
}

void SwitchbotKeypadBridge::push_disconnect_() {
  std::lock_guard<std::mutex> lk(this->rx_mutex_);
  this->rx_queue_.push_back({QueuedEvent::DISCONNECT, ""});
}

void SwitchbotKeypadBridge::push_rx_(const std::string &frame) {
  std::lock_guard<std::mutex> lk(this->rx_mutex_);
  this->rx_queue_.push_back({QueuedEvent::RX, frame});
}

// ---------------------------------------------------------------------------
// Component lifecycle
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::setup() {
  // Load — or, on first boot, generate — the 16-byte AES-128 session key.
  // reset_pairing() rotates it; it is never part of the YAML config.
  this->shared_key_pref_ =
      global_preferences->make_preference<std::array<uint8_t, 16>>(0x534B4559UL /* 'SKEY' */);
  if (!this->shared_key_pref_.load(&this->shared_key_)) {
    this->create_shared_key_();
    ESP_LOGI(TAG, "Generated a fresh shared key");
  }

  // Restore the linked keypad name (if any) and publish it to the sensor.
  this->keypad_name_pref_ = global_preferences->make_preference<char[KEYPAD_NAME_MAX]>(
      0x534B5042UL /* 'SKPB' */);
  char stored_name[KEYPAD_NAME_MAX] = {};
  bool have_keypad = false;
  if (this->keypad_name_pref_.load(&stored_name) && stored_name[0] != '\0') {
    stored_name[KEYPAD_NAME_MAX - 1] = '\0';
    have_keypad = true;
    if (this->keypad_text_sensor_ != nullptr) {
      this->keypad_text_sensor_->publish_state(stored_name);
    }
    ESP_LOGI(TAG, "Linked keypad: '%s'", stored_name);
  } else {
    if (this->keypad_text_sensor_ != nullptr) {
      this->keypad_text_sensor_->publish_state("Unlinked");
    }
  }
  this->keypad_paired_ = have_keypad;

  // Restore the keypad MAC + family used by the battery advert scan. Missing
  // for keypads linked before this field existed — the scan learns it then.
  this->keypad_info_pref_ =
      global_preferences->make_preference<KeypadInfo>(0x534B4D43UL /* 'SKMC' */);
  if (!this->keypad_info_pref_.load(&this->keypad_info_)) {
    this->keypad_info_ = KeypadInfo{};
  }
  this->sync_expected_slot_(static_cast<KeypadFamily>(this->keypad_info_.family),
                            this->keypad_info_.valid != 0);
  this->battery_scan_callbacks_ = new BatteryScanCallbacks(this);
  this->next_battery_scan_at_ = millis() + BATTERY_SCAN_RETRY_MS;

  this->session_.set_aes_key(this->shared_key_);
  if (!this->prepare_ble_()) {
    this->mark_failed();
    return;
  }
  ESP_LOGI(TAG, "Ready. Advertising on %s",
           NimBLEDevice::getAddress().toString().c_str());

  // With no keypad linked yet, loop() starts linking from the configured
  // credentials shortly after boot; nothing to do here.
  this->next_pair_attempt_at_ = millis() + PAIR_FIRST_ATTEMPT_MS;
}

void SwitchbotKeypadBridge::loop() {
  this->poll_pairing_();
  this->apply_pending_pairing_();
  this->maybe_start_pairing_();
  this->update_rearm_timer_();
  this->update_auth_backoff_();
  this->update_iv_expiry_();

  // Drain the RX queue. Swapping the vector out keeps the critical section
  // free of allocation and copying, so the NimBLE task never waits on it.
  std::vector<QueuedEvent> pending;
  {
    std::lock_guard<std::mutex> lk(this->rx_mutex_);
    pending.swap(this->rx_queue_);
  }

  for (const auto &ev : pending) {
    if (ev.type == QueuedEvent::CONNECT) {
      ESP_LOGI(TAG, "Keypad connected");
      this->iv_expire_pending_ = false;
      this->session_.reset_transport();
    } else if (ev.type == QueuedEvent::DISCONNECT) {
      ESP_LOGI(TAG, "Keypad disconnected, restarting advertising");
      this->session_.reset_transport();
      if (this->iv_expire_after_ms_ != 0) {
        this->iv_expire_pending_ = true;
        this->iv_expire_at_ = millis() + this->iv_expire_after_ms_;
      }
      NimBLEDevice::startAdvertising();
    } else if (ev.type == QueuedEvent::RX) {
      this->on_rx_frame_(ev.frame);
    }
  }

  if (this->keypad_battery_level_sensor_ != nullptr) {
    this->apply_pending_keypad_battery_();
    this->maybe_finish_battery_scan_();
    this->maybe_start_battery_scan_();
  }
}

void SwitchbotKeypadBridge::apply_pending_pairing_() {
  if (this->pending_pair_apply_.exchange(false, std::memory_order_acquire)) {
    const std::string &name = this->pending_keypad_name_;

    // Persist the name so it survives a reboot and can be re-published.
    char buf[KEYPAD_NAME_MAX] = {};
    name.copy(buf, sizeof(buf) - 1);
    const bool saved = this->keypad_name_pref_.save(&buf);

    // Persist the keypad's MAC + family for the battery advert scan.
    KeypadInfo info{};
    if (parse_mac_pretty(this->pending_keypad_mac_, info.mac)) {
      info.family = static_cast<uint8_t>(this->pending_keypad_family_);
      info.valid = 1;
    }
    this->keypad_info_ = info;
    this->sync_expected_slot_(this->pending_keypad_family_, info.valid != 0);
    this->keypad_state_.rearm();
    this->save_and_sync_(this->keypad_info_pref_, &this->keypad_info_);

    this->keypad_paired_ = true;
    this->last_keypad_battery_ = -1;
    // Pick the new keypad's battery up shortly, not a full interval away.
    this->next_battery_scan_at_ = millis() + 10000;

    this->publish_text_or_unlinked_(this->keypad_text_sensor_, name.c_str());
    ESP_LOGI(TAG, "Linked keypad: '%s' (nvs save %s)", name.c_str(),
             saved ? "ok" : "FAILED");
  }
}

void SwitchbotKeypadBridge::maybe_start_pairing_() {
  if (this->keypad_paired_ || !this->pair_job_id_.empty() ||
      this->is_pairing_active()) {
    return;
  }
  if (static_cast<int32_t>(millis() - this->next_pair_attempt_at_) < 0) {
    return;
  }
  this->next_pair_attempt_at_ = millis() + PAIR_RETRY_MS;

  // The job runs blocking scans on the shared NimBLE scan singleton, and a
  // connected keypad does not advertise: defer rather than fight either.
  if (this->server_ != nullptr && this->server_->getConnectedCount() > 0) {
    return;
  }
  this->stop_battery_scan_();

  KeypadPairer::Request req;
  req.keypad_mac = this->keypad_mac_;
  // The pairer takes the real family from the keypad's live advertisement;
  // start with the longer (Vision) step list.
  req.family = KeypadFamily::VISION;
  req.key_id = static_cast<int>(this->keypad_key_id_);
  req.key.assign(this->keypad_key_.begin(), this->keypad_key_.end());
  req.shared_token = this->shared_key_;
  req.esp_mac = addr_bytes(NimBLEDevice::getAddress());

  this->pair_job_id_ = this->pairer_.start(std::move(req));
  if (this->pair_job_id_.empty()) {
    ESP_LOGW(TAG, "Could not start the keypad link job");
  } else {
    ESP_LOGI(TAG, "Linking keypad %s — put it in pairing mode if this fails",
             this->keypad_mac_.c_str());
  }
}

void SwitchbotKeypadBridge::poll_pairing_() {
  if (this->pair_job_id_.empty()) {
    return;
  }
  const auto state = this->pairer_.state();
  if (state != KeypadPairer::State::SUCCESS && state != KeypadPairer::State::FAILED) {
    return;
  }
  const KeypadPairer::Status st = this->pairer_.status();
  if (st.job_id != this->pair_job_id_) {
    return;
  }
  this->pair_job_id_.clear();
  if (state == KeypadPairer::State::FAILED) {
    ESP_LOGW(TAG, "Keypad link failed (%s); retrying in %us", st.error.c_str(),
             static_cast<unsigned>(PAIR_RETRY_MS / 1000));
    return;
  }
  this->pending_keypad_name_ = this->keypad_mac_;
  this->pending_keypad_mac_ = st.keypad_mac;
  this->pending_keypad_family_ = st.family;
  this->pending_pair_apply_.store(true, std::memory_order_release);
}

void SwitchbotKeypadBridge::reset_pairing() {
  ESP_LOGI(TAG, "Resetting the keypad link — rotating the shared key and re-linking");

  // Rotate the key and update the live session: the previously linked keypad
  // can no longer command the bridge, with no reboot needed.
  this->create_shared_key_();
  this->session_.set_aes_key(this->shared_key_);
  this->auth_failure_streak_ = 0;
  this->auth_backoff_active_.store(false, std::memory_order_release);

  // Stop an in-flight battery scan window: the pairing job's blocking scans
  // share the NimBLE scan singleton and must not race it.
  this->stop_battery_scan_();

  // Forget the linked keypad name and its battery-scan identity.
  char empty[KEYPAD_NAME_MAX] = {};
  this->keypad_name_pref_.save(&empty);
  this->keypad_info_ = KeypadInfo{};
  this->keypad_info_pref_.save(&this->keypad_info_);
  global_preferences->sync();
  this->publish_text_or_unlinked_(this->keypad_text_sensor_, nullptr);
  this->keypad_paired_ = false;
  this->reset_battery_sensor_(this->keypad_battery_level_sensor_,
                              this->last_keypad_battery_);

  // Invalidate any in-flight BLE session — it is keyed to the old secret —
  // and forget the learned token slot along with it.
  this->session_.reset();
  this->session_.forget_slot();
  this->sync_expected_slot_(KeypadFamily::ORIGINAL, false);
  this->iv_expire_pending_ = false;
  this->keypad_state_.rearm();

  // Link the keypad again with the rotated key.
  this->pair_job_id_.clear();
  this->next_pair_attempt_at_ = millis() + 2000;
  ESP_LOGI(TAG, "Reset complete — the keypad will be linked again shortly");
}

void ResetButton::press_action() {
  if (this->parent_->is_pairing_active()) {
    ESP_LOGW(TAG, "A keypad link is in progress, ignoring Reset action");
    return;
  }
  this->parent_->reset_pairing();
}

void SwitchbotKeypadBridge::rearm() {
  this->keypad_state_.rearm();
  ESP_LOGI(TAG, "Reporting locked state on the next keypad poll (rearm)");
}

void SwitchbotKeypadBridge::update_rearm_timer_() {
  if (this->keypad_state_.update(millis())) {
    ESP_LOGI(TAG, "Face/palm rearm timer expired; reporting locked state on the next keypad poll");
  }
}

void SwitchbotKeypadBridge::dump_config() {
  ESP_LOGCONFIG(TAG, "SwitchBot Keypad Bridge:");
  ESP_LOGCONFIG(TAG, "  BLE address: %s", NimBLEDevice::getAddress().toString().c_str());
  ESP_LOGCONFIG(TAG, "  Keypad: %s (key id 0x%02X)", this->keypad_mac_.c_str(),
                this->keypad_key_id_);
  ESP_LOGCONFIG(TAG, "  Face/palm rearm after: %ums (0 = disabled)",
                static_cast<unsigned>(this->keypad_state_.rearm_after()));
  if (this->keypad_battery_level_sensor_ != nullptr) {
    ESP_LOGCONFIG(TAG, "  Battery refresh interval: %us",
                  static_cast<unsigned>(this->battery_scan_interval_ms_ / 1000));
  }
  if (this->is_failed()) {
    ESP_LOGE(TAG, "  Initialization failed - see previous errors");
  }
}

void SwitchbotKeypadBridge::create_shared_key_() {
  esp_fill_random(this->shared_key_.data(), this->shared_key_.size());
  this->shared_key_pref_.save(&this->shared_key_);
  global_preferences->sync();
}

bool SwitchbotKeypadBridge::prepare_ble_() {
  // Spoof a SwitchBot-OUI BLE address: keep the chip-unique tail, replace
  // the leading three bytes. The Vision keypad filters scan results on this
  // prefix and would otherwise ignore the bridge. Must run before NimBLE
  // init so the controller picks up the patched base MAC.
  uint8_t base[6];
  esp_err_t err = esp_efuse_mac_get_default(base);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "esp_efuse_mac_get_default failed (err=0x%X)", err);
    return false;
  }
  std::memcpy(base, SPOOFED_OUI, sizeof(SPOOFED_OUI));
  err = esp_base_mac_addr_set(base);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "esp_base_mac_addr_set failed (err=0x%X)", err);
    return false;
  }
  ESP_LOGD(TAG, "Base MAC set to %02X:%02X:%02X:%02X:%02X:%02X (SwitchBot OUI spoof)",
           base[0], base[1], base[2], base[3], base[4], base[5]);

  NimBLEDevice::init("WoLock");
  NimBLEDevice::setPower(ESP_PWR_LVL_P9);

  this->server_ = NimBLEDevice::createServer();
  this->server_->setCallbacks(new ServerCallbacks(this));

  NimBLEService *service = this->server_->createService(SWITCHBOT_SERVICE_UUID);
  this->tx_characteristic_ =
      service->createCharacteristic(SWITCHBOT_TX_CHAR_UUID, NIMBLE_PROPERTY::NOTIFY);
  NimBLECharacteristic *rx = service->createCharacteristic(
      SWITCHBOT_RX_CHAR_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  rx->setCallbacks(new RxCharCallbacks(this));

  NimBLEAdvertising *advertising = NimBLEDevice::getAdvertising();
  advertising->addServiceUUID(service->getUUID());
  advertising->setManufacturerData(
      std::string(reinterpret_cast<const char *>(ADVERTISING_MFG_DATA), sizeof(ADVERTISING_MFG_DATA)));
  advertising->start();
  return true;
}

// ---------------------------------------------------------------------------
// RX path
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::on_rx_frame_(const std::string &frame) {
  if (this->auth_backoff_active_.load(std::memory_order_acquire)) {
    return;
  }
  switch (this->session_.process_frame(frame)) {
    case LockSession::Action::SEND_IV:
      this->notify_(this->session_.iv_response(), this->session_.iv_response_size());
      return;
    case LockSession::Action::COMMAND:
      this->auth_failure_streak_ = 0;
      this->handle_command_(this->session_.header(), this->session_.command());
      return;
    case LockSession::Action::AUTH_FAILED:
      this->handle_auth_failure_();
      return;
    case LockSession::Action::NONE:
    default:
      return;  // dropped — the session logged why
  }
}

void SwitchbotKeypadBridge::handle_command_(const FrameHeader &header, const DecodedCommand &command) {
  // Publish decoded Home Assistant events immediately: the event reports the
  // keypad action itself.
  switch (command.type) {
    case CommandType::LOCK:
      ESP_LOGI(TAG, "Lock");
      this->keypad_state_.rearm();
      this->publish_lock_();
      break;

    case CommandType::UNLOCK:
      ESP_LOGI(TAG, "Unlock: method=%s (0x%02X) index=%d",
               unlock_method_name(command.method),
               static_cast<uint8_t>(command.method), command.credential_index);
      // Start before callbacks so an on_unlock automation can rearm explicitly.
      this->keypad_state_.unlock(millis());
      this->publish_unlock_(command.method, command.credential_index);
      break;

    case CommandType::STATE_POLL:
      ESP_LOGV(TAG, "State poll");
      break;

    case CommandType::DOORBELL:
      ESP_LOGI(TAG, "Doorbell");
      this->publish_doorbell_();
      break;

    case CommandType::UNKNOWN:
    default:
      break;
  }

  this->send_local_response_(header, command);
}

// Answer the keypad locally with the lock-style reply it expects.
void SwitchbotKeypadBridge::send_local_response_(const FrameHeader &header,
                                                 const DecodedCommand &command) {
  switch (command.type) {
    case CommandType::LOCK:
      this->send_encrypted_response_(header, RESPONSE_LOCK, sizeof(RESPONSE_LOCK));
      return;
    case CommandType::UNLOCK:
      this->send_encrypted_response_(header, RESPONSE_UNLOCK, sizeof(RESPONSE_UNLOCK));
      return;
    case CommandType::STATE_POLL:
      this->handle_state_poll_(header);
      return;
    case CommandType::DOORBELL:
      this->send_ack_(header);
      return;
    case CommandType::UNKNOWN:
    default:
      this->send_ack_(header);
      return;
  }
}

void SwitchbotKeypadBridge::handle_state_poll_(const FrameHeader &header) {
  this->update_rearm_timer_();
  uint8_t state_payload[1 + sizeof(STATE_PAYLOAD_TAIL)];
  state_payload[0] = static_cast<uint8_t>(this->keypad_state_.lock_state());
  std::memcpy(state_payload + 1, STATE_PAYLOAD_TAIL, sizeof(STATE_PAYLOAD_TAIL));
  this->send_encrypted_response_(header, state_payload, sizeof(state_payload));
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::send_ack_(const FrameHeader &header) {
  const uint8_t ack[LockSession::HEADER_LEN] = {0x01, header.key_id, header.tag_a, header.tag_b};
  ESP_LOGV(TAG, "TX keypad ack %s",
           hex_pretty(ack, sizeof(ack)).c_str());
  this->notify_(ack, sizeof(ack));
}

void SwitchbotKeypadBridge::send_encrypted_response_(const FrameHeader &header,
                                                    const uint8_t *plaintext, size_t length) {
  ESP_LOGV(TAG, "TX keypad plaintext %s",
           hex_pretty(plaintext, length).c_str());
  uint8_t packet[LockSession::MAX_PACKET];
  const size_t n = this->session_.encrypt_response(header, plaintext, length, packet);
  if (n == 0) {
    return;  // error already logged
  }
  ESP_LOGV(TAG, "TX keypad %s", hex_pretty(packet, n).c_str());
  this->notify_(packet, n);
}

void SwitchbotKeypadBridge::notify_(const uint8_t *data, size_t length) {
  this->tx_characteristic_->setValue(data, length);
  this->tx_characteristic_->notify();
}

// ---------------------------------------------------------------------------
// Eventing
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::publish_lock_() {
  if (this->keypad_event_ != nullptr) {
    this->keypad_event_->trigger("Lock");
  }
  this->on_lock_callbacks_.call();
}

void SwitchbotKeypadBridge::publish_unlock_(UnlockMethod method, int index) {
  const char *method_str = unlock_method_name(method);
  if (this->keypad_event_ != nullptr) {
    this->keypad_event_->trigger("Unlock");
  }
  this->on_unlock_callbacks_.call(std::string(method_str), index);
}

void SwitchbotKeypadBridge::publish_doorbell_() {
  if (this->keypad_event_ != nullptr) {
    this->keypad_event_->trigger("Doorbell");
  }
  this->on_doorbell_callbacks_.call();
}

void SwitchbotKeypadBridge::save_and_sync_(ESPPreferenceObject &pref,
                                           const KeypadInfo *value) {
  pref.save(value);
  global_preferences->sync();
}

void SwitchbotKeypadBridge::publish_text_or_unlinked_(
    text_sensor::TextSensor *sensor, const char *value) {
  if (sensor == nullptr) {
    return;
  }
  sensor->publish_state((value != nullptr && value[0] != '\0') ? value : "Unlinked");
}

void SwitchbotKeypadBridge::publish_battery_if_changed_(
    sensor::Sensor *sensor, int value, int &last, const char *label) {
  ESP_LOGD(TAG, "%s battery: %d%%", label, value);
  if (sensor != nullptr && value != last) {
    last = value;
    sensor->publish_state(static_cast<float>(value));
  }
}

void SwitchbotKeypadBridge::reset_battery_sensor_(sensor::Sensor *sensor,
                                                  int &last) {
  last = -1;
  if (sensor != nullptr) {
    sensor->publish_state(NAN);
  }
}

// ---------------------------------------------------------------------------
// Battery refresh (advertisement scan)
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::maybe_start_battery_scan_() {
  const uint32_t now = millis();

  if (this->battery_scan_active_.load(std::memory_order_acquire)) {
    // NimBLE drops isScanning() when the window elapses or stop() ran.
    if (!NimBLEDevice::getScan()->isScanning()) {
      this->stop_battery_scan_();
      this->next_battery_scan_at_ = now + this->battery_scan_interval_ms_;
    }
    return;
  }

  if (static_cast<int32_t>(now - this->next_battery_scan_at_) < 0) {
    return;
  }

  const bool wants_keypad =
      this->keypad_battery_level_sensor_ != nullptr && this->keypad_paired_;
  if (!wants_keypad) {
    this->next_battery_scan_at_ = now + BATTERY_SCAN_RETRY_MS;
    return;
  }

  // The scan singleton is shared with the pairing flows (which run blocking
  // scans), and the keypad does not advertise while it holds a connection to
  // us — defer rather than fight either.
  if (this->background_ble_busy_() ||
      NimBLEDevice::getScan()->isScanning()) {
    this->next_battery_scan_at_ = now + BATTERY_SCAN_RETRY_MS;
    return;
  }

  this->battery_scan_wants_keypad_ = wants_keypad;
  this->keypad_battery_scan_found_ = false;
  this->battery_scan_keypad_known_ = this->keypad_info_.valid != 0;
  if (this->battery_scan_keypad_known_) {
    std::memcpy(this->battery_scan_keypad_mac_, this->keypad_info_.mac,
                sizeof(this->battery_scan_keypad_mac_));
    this->battery_scan_keypad_family_ = this->keypad_info_.family;
  }

  NimBLEScan *scan = NimBLEDevice::getScan();
  scan->setScanCallbacks(this->battery_scan_callbacks_, false);
  configure_switchbot_scan(scan);
  this->battery_scan_active_.store(true, std::memory_order_release);
  if (scan->start(BATTERY_SCAN_DURATION_MS, false, true)) {
    ESP_LOGD(TAG, "Battery scan window opened (%u ms)",
             static_cast<unsigned>(BATTERY_SCAN_DURATION_MS));
  } else {
    ESP_LOGW(TAG, "Battery scan failed to start");
    this->stop_battery_scan_();
    this->next_battery_scan_at_ = now + BATTERY_SCAN_RETRY_MS;
  }
}

void SwitchbotKeypadBridge::handle_battery_advert_(const NimBLEAdvertisedDevice *adv) {
  // The callbacks stay registered on the shared scan singleton, so pairing
  // scans fire them too — only act inside our own scan window.
  if (!this->battery_scan_active_.load(std::memory_order_acquire)) {
    return;
  }

  const std::array<uint8_t, 6> mac = addr_bytes(adv->getAddress());
  const std::vector<uint8_t> sd = switchbot_service_data(adv);

  std::string mfr;
  if (adv->haveManufacturerData()) {
    mfr = adv->getManufacturerData();
  }

  if (this->battery_scan_wants_keypad_ && !this->keypad_battery_scan_found_) {
    bool keypad_match = false;
    KeypadFamily family = KeypadFamily::ORIGINAL;
    if (this->battery_scan_keypad_known_) {
      keypad_match =
          std::memcmp(mac.data(), this->battery_scan_keypad_mac_, mac.size()) == 0;
      family = static_cast<KeypadFamily>(this->battery_scan_keypad_family_);
    } else {
      // Keypad linked before the MAC was persisted: adopt the first advert
      // matching a known keypad signature (loop() persists it).
      const KeypadIdent ident = identify_keypad(sd.data(), sd.size());
      keypad_match = ident.is_keypad;
      family = ident.family;
    }

    if (keypad_match) {
      const int battery = parse_keypad_battery(
          family, sd.data(), sd.size(),
          reinterpret_cast<const uint8_t *>(mfr.data()), mfr.size());
      if (battery >= 0) {
        std::lock_guard<std::mutex> lk(this->rx_mutex_);
        this->keypad_battery_advert_value_ = battery;
        std::memcpy(this->keypad_battery_advert_mac_, mac.data(), mac.size());
        this->keypad_battery_advert_family_ = static_cast<uint8_t>(family);
        this->keypad_battery_advert_pending_ = true;
      }
    }
  }

}

// ---------------------------------------------------------------------------
// Battery advertisement scan
// ---------------------------------------------------------------------------

void SwitchbotKeypadBridge::apply_pending_keypad_battery_() {
  int value;
  uint8_t mac[6];
  uint8_t family;
  {
    std::lock_guard<std::mutex> lk(this->rx_mutex_);
    if (!this->keypad_battery_advert_pending_) return;
    this->keypad_battery_advert_pending_ = false;
    value = this->keypad_battery_advert_value_;
    std::memcpy(mac, this->keypad_battery_advert_mac_, sizeof(mac));
    family = this->keypad_battery_advert_family_;
  }

  if (this->keypad_info_.valid == 0) {
    std::memcpy(this->keypad_info_.mac, mac, sizeof(this->keypad_info_.mac));
    this->keypad_info_.family = family;
    this->keypad_info_.valid = 1;
    this->sync_expected_slot_(static_cast<KeypadFamily>(family), true);
    this->save_and_sync_(this->keypad_info_pref_, &this->keypad_info_);
    ESP_LOGI(TAG, "Learned keypad MAC %02X:%02X:%02X:%02X:%02X:%02X from advertisement",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  }

  // Mark this target as satisfied; the window closes once every expected
  // target has reported.
  this->keypad_battery_scan_found_ = true;
  this->publish_battery_if_changed_(this->keypad_battery_level_sensor_, value,
                                    this->last_keypad_battery_, "Keypad");
}

void SwitchbotKeypadBridge::maybe_finish_battery_scan_() {
  if (!this->battery_scan_active_.load(std::memory_order_acquire)) {
    return;
  }
  if (this->battery_scan_wants_keypad_ && !this->keypad_battery_scan_found_) {
    return;
  }
  this->stop_battery_scan_();
  this->next_battery_scan_at_ = millis() + this->battery_scan_interval_ms_;
}

void SwitchbotKeypadBridge::stop_battery_scan_() {
  if (this->battery_scan_active_.exchange(false, std::memory_order_acq_rel)) {
    NimBLEScan *scan = NimBLEDevice::getScan();
    if (scan->isScanning()) {
      scan->stop();
    }
    scan->clearResults();
  }
  this->battery_scan_wants_keypad_ = false;
  this->keypad_battery_scan_found_ = false;
  this->battery_scan_keypad_known_ = false;
}

bool SwitchbotKeypadBridge::background_ble_busy_() const {
  return this->is_pairing_active() ||
         (this->server_ != nullptr && this->server_->getConnectedCount() > 0);
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
