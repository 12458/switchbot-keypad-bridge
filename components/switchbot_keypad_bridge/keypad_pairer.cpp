#include "keypad_pairer.h"

#include <host/ble_gap.h>
#include <mbedtls/platform_util.h>

#include <cstring>
#include <utility>
#include <vector>

#include "esphome/core/log.h"
#include "aes_gcm.h"
#include "ble_utils.h"
#include "mac_utils.h"

namespace esphome {
namespace switchbot_keypad_bridge {

namespace {

const char *const TAG = "switchbot_keypad_bridge.pairer";

// Per-family pairing dialect: the BLE handshake constants that differ
// between the Original and Vision keypad families.
struct FamilyPreset {
  uint8_t shared_slot;
  uint8_t slot_init_nonce;
  const uint8_t *enter_pairing;
  size_t enter_pairing_len;
  const uint8_t *capabilities_probe;  // may be nullptr
  size_t capabilities_probe_len;
  const uint8_t *finalize_tail;
  size_t finalize_tail_len;
  const uint8_t *enable_doorbell;     // may be nullptr (Vision-only)
  size_t enable_doorbell_len;
};

constexpr uint8_t ORIGINAL_ENTER_PAIRING[]    = {0x0f, 0x52, 0x01, 0x07, 0x00};
constexpr uint8_t ORIGINAL_FINALIZE_TAIL[]    = {0x00, 0x08, 0x09, 0x04, 0x05, 0x07};

constexpr uint8_t VISION_ENTER_PAIRING[]      = {0x0f, 0x53, 0x01, 0x07};
constexpr uint8_t VISION_CAPABILITIES_PROBE[] = {0x0f, 0x53, 0x07, 0x03};
constexpr uint8_t VISION_FINALIZE_TAIL[]      = {0x04, 0x04, 0x01, 0x05, 0x08, 0x09};
constexpr uint8_t VISION_ENABLE_DOORBELL[]    = {0x0f, 0x52, 0x01, 0x09, 0x02, 0x01, 0x01};

constexpr FamilyPreset ORIGINAL_PRESET = {
    0x88, 0x69,
    ORIGINAL_ENTER_PAIRING,    sizeof(ORIGINAL_ENTER_PAIRING),
    nullptr,                   0,
    ORIGINAL_FINALIZE_TAIL,    sizeof(ORIGINAL_FINALIZE_TAIL),
    nullptr,                   0,
};
constexpr FamilyPreset VISION_PRESET = {
    0xC6, 0x80,
    VISION_ENTER_PAIRING,      sizeof(VISION_ENTER_PAIRING),
    VISION_CAPABILITIES_PROBE, sizeof(VISION_CAPABILITIES_PROBE),
    VISION_FINALIZE_TAIL,      sizeof(VISION_FINALIZE_TAIL),
    VISION_ENABLE_DOORBELL,    sizeof(VISION_ENABLE_DOORBELL),
};

const FamilyPreset &preset_for(KeypadFamily f) {
  return f == KeypadFamily::VISION ? VISION_PRESET : ORIGINAL_PRESET;
}

NimBLEAddress discover_target(const std::string &mac_pretty, uint32_t timeout_ms,
                              KeypadIdent &ident_out) {
  NimBLEScan *scan = NimBLEDevice::getScan();
  configure_switchbot_scan(scan);
  const std::string target = upper_mac(mac_pretty);

  NimBLEScanResults results = scan->getResults(timeout_ms, false);
  for (int i = 0; i < results.getCount(); ++i) {
    const NimBLEAdvertisedDevice *adv = results.getDevice(i);
    if (upper_mac(adv->getAddress().toString()) == target) {
      const std::vector<uint8_t> sd = switchbot_service_data(adv);
      ident_out = identify_keypad(sd.data(), sd.size());
      ESP_LOGI(TAG, "Found keypad %s (addr_type=%d, advert=%s)",
               mac_pretty.c_str(), adv->getAddressType(),
               ident_out.is_keypad ? keypad_family_str(ident_out.family) : "unrecognised");
      return adv->getAddress();
    }
  }
  return NimBLEAddress{};
}

}  // namespace

bool KeypadPairer::start(Request req) {
  auto *req_heap = new Request(std::move(req));
  {
    std::lock_guard<std::mutex> lk(this->mu_);
    if (this->status_.state == State::RUNNING) {
      delete req_heap;
      return false;
    }
    this->key_ = req_heap->key;
    this->key_id_ = req_heap->key_id;
    this->iv_received_ = false;
    this->iv_rejected_mode_ = false;

    if (this->ack_sem_ == nullptr) {
      this->ack_sem_ = xSemaphoreCreateBinary();
    }
    while (xSemaphoreTake(this->ack_sem_, 0) == pdTRUE) { /* drain */ }

    this->status_ = Status{};
    this->status_.state = State::RUNNING;
  }

  struct TaskCtx {
    KeypadPairer *self;
    Request *req;
  };
  auto *ctx = new TaskCtx{this, req_heap};

  const BaseType_t rc = xTaskCreatePinnedToCore(
      [](void *raw) {
        auto *c = static_cast<TaskCtx *>(raw);
        c->self->execute_(*c->req);
        delete c->req;
        delete c;
        vTaskDelete(nullptr);
      },
      "kp-pair", 8192, ctx, tskIDLE_PRIORITY + 2, nullptr, 0);

  if (rc != pdPASS) {
    delete ctx;
    delete req_heap;
    this->finish_failed_("Could not start keypad-link task");
    return false;
  }
  return true;
}

KeypadPairer::State KeypadPairer::state() const {
  std::lock_guard<std::mutex> lk(this->mu_);
  return this->status_.state;
}

bool KeypadPairer::consume_result(Status &out) {
  std::lock_guard<std::mutex> lk(this->mu_);
  if (this->status_.state != State::SUCCESS &&
      this->status_.state != State::FAILED) {
    return false;
  }
  out = std::move(this->status_);
  this->status_ = Status{};
  return true;
}

void KeypadPairer::finish_success_(KeypadFamily family, bool legacy_ctr) {
  ESP_LOGI(TAG, "Keypad link successful");
  std::lock_guard<std::mutex> lk(this->mu_);
  this->status_.state = State::SUCCESS;
  this->status_.error.clear();
  this->status_.family = family;
  this->status_.legacy_ctr = legacy_ctr;
}

void KeypadPairer::finish_failed_(const std::string &err) {
  ESP_LOGW(TAG, "Keypad link failed: %s", err.c_str());
  std::lock_guard<std::mutex> lk(this->mu_);
  this->status_.state = State::FAILED;
  this->status_.error = err;
}

void KeypadPairer::on_notify_(const uint8_t *data, size_t length) {
  if (length == 20 && data[0] == 0x01 && data[1] == 0x00) {
    if (data[2] == 0x01) {
      std::memcpy(this->iv_.data(), data + 4, 12);
      this->ctr_mode_.store(false);
      this->iv_received_.store(true);
    } else if (data[2] == 0x00 && this->allow_legacy_ctr_) {
      ESP_LOGW(TAG, "Keypad uses legacy AES-CTR (CVE-2026-8374); allowed by allow_legacy_ctr");
      std::memcpy(this->iv_.data(), data + 4, 16);
      this->ctr_mode_.store(true);
      this->iv_received_.store(true);
    } else {
      ESP_LOGE(TAG, "Keypad offered unsupported encryption mode 0x%02X", data[2]);
      this->iv_rejected_mode_.store(true);
    }
  }
  if (this->ack_sem_ != nullptr) {
    xSemaphoreGive(this->ack_sem_);
  }
}

bool KeypadPairer::send_command_(NimBLERemoteCharacteristic *rx,
                                 const uint8_t *plaintext, size_t plaintext_len) {
  std::vector<uint8_t> frame(4 + plaintext_len);
  const bool ctr = this->ctr_mode_.load();
  frame[0] = 0x57;
  frame[1] = this->key_id_;
  if (ctr) {
    // Legacy: header carries IV[0..1]; the IV is never incremented.
    frame[2] = this->iv_[0];
    frame[3] = this->iv_[1];
    if (!aes_ctr_xcrypt_raw_key(this->key_.data(), this->iv_.data(),
                                plaintext, frame.data() + 4, plaintext_len)) {
      return false;
    }
  } else {
    uint8_t tag[16]{};
    if (!aes_gcm_encrypt_raw_key(this->key_.data(), this->iv_.data(),
                                 plaintext, frame.data() + 4, plaintext_len, tag)) {
      return false;
    }
    frame[2] = tag[0];
    frame[3] = tag[1];
    mbedtls_platform_zeroize(tag, sizeof(tag));
  }

  while (xSemaphoreTake(this->ack_sem_, 0) == pdTRUE) { /* drain */ }
  if (!rx->writeValue(frame.data(), frame.size(), /*response=*/true)) {
    return false;
  }
  xSemaphoreTake(this->ack_sem_, pdMS_TO_TICKS(800));
  if (!ctr) {
    std::array<uint8_t, 12> gcm_iv;
    std::memcpy(gcm_iv.data(), this->iv_.data(), 12);
    increment_gcm_iv(gcm_iv);
    std::memcpy(this->iv_.data(), gcm_iv.data(), 12);
  }
  return true;
}

void KeypadPairer::execute_(Request &req) {
  struct KeyCleanup {
    std::array<uint8_t, 16> &key_copy;
    std::array<uint8_t, 16> &iv;
    Request &request;
    ~KeyCleanup() {
      mbedtls_platform_zeroize(key_copy.data(), key_copy.size());
      mbedtls_platform_zeroize(iv.data(), iv.size());
      mbedtls_platform_zeroize(request.key.data(), request.key.size());
      mbedtls_platform_zeroize(request.shared_token.data(), request.shared_token.size());
    }
  } key_cleanup{this->key_, this->iv_, req};

  this->allow_legacy_ctr_ = req.allow_legacy_ctr;
  this->ctr_mode_.store(false);
  KeypadIdent ident;
  NimBLEAddress target = discover_target(req.keypad_mac, 6000, ident);
  if (target.isNull()) {
    this->finish_failed_("Could not see the keypad over BLE. Keep it within 2 m and retry.");
    return;
  }

  // Live advertisement decides the protocol dialect; Vision is the fallback.
  const KeypadFamily family = ident.is_keypad ? ident.family : KeypadFamily::VISION;
  ESP_LOGI(TAG, "Linking keypad as %s family", keypad_family_str(family));
  const FamilyPreset &preset = preset_for(family);

  {
    struct ble_gap_conn_desc desc{};
    if (ble_gap_conn_find_by_addr(target.getBase(), &desc) == 0) {
      ESP_LOGI(TAG, "Keypad still connected as peripheral (h=%u), terminating before pair",
               desc.conn_handle);
      ble_gap_terminate(desc.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
      vTaskDelay(pdMS_TO_TICKS(600));
    }
  }

  SwitchbotGattConnection gatt;
  std::string error;
  if (!connect_switchbot_service(target, 10000, gatt, error)) {
    this->finish_failed_(error);
    return;
  }

  struct ClientGuard {
    NimBLEClient *client;
    ~ClientGuard() {
      if (client != nullptr) {
        client->disconnect();
        NimBLEDevice::deleteClient(client);
      }
    }
  } client_guard{gatt.client};

  NimBLERemoteCharacteristic *rx = gatt.rx;
  NimBLERemoteCharacteristic *tx = gatt.tx;

  tx->subscribe(true,
                [this](NimBLERemoteCharacteristic *, uint8_t *data,
                       size_t length, bool /*is_notify*/) {
                  this->on_notify_(data, length);
                });

  while (xSemaphoreTake(this->ack_sem_, 0) == pdTRUE) { /* drain */ }
  uint8_t iv_req[8] = {0x57, 0x00, 0x00, 0x00, 0x0F, 0x21, 0x03, this->key_id_};
  if (!rx->writeValue(iv_req, sizeof(iv_req), /*response=*/true)) {
    this->finish_failed_("Could not request session IV from keypad.");
    return;
  }
  for (int i = 0; i < 6 && !this->iv_received_.load() && !this->iv_rejected_mode_.load(); ++i) {
    xSemaphoreTake(this->ack_sem_, pdMS_TO_TICKS(500));
  }
  if (this->iv_rejected_mode_.load()) {
    this->finish_failed_(
        "Keypad uses legacy AES-CTR; update its firmware to an AES-GCM release (CVE-2026-8374), "
        "or set allow_legacy_ctr: true to accept the insecure mode.");
    return;
  }
  if (!this->iv_received_.load()) {
    this->finish_failed_("Keypad did not open a session. Reset it into pairing mode and retry.");
    return;
  }

  if (!this->send_command_(rx, preset.enter_pairing, preset.enter_pairing_len)) {
    this->finish_failed_("enter_pairing rejected.");
    return;
  }
  if (preset.capabilities_probe != nullptr) {
    this->send_command_(rx, preset.capabilities_probe, preset.capabilities_probe_len);
  }
  uint8_t prep[] = {0x06, 0x03};
  this->send_command_(rx, prep, sizeof(prep));

  uint8_t slot_init[] = {0x0F, 0x20, 0x03, preset.shared_slot, preset.slot_init_nonce};
  if (!this->send_command_(rx, slot_init, sizeof(slot_init))) {
    this->finish_failed_("Could not open the keypad's key slot.");
    return;
  }

  uint8_t tok[5 + 8];
  tok[0] = 0x0F; tok[1] = 0x20; tok[2] = 0x04; tok[3] = preset.shared_slot;
  for (uint8_t half = 0; half < 2; ++half) {
    tok[4] = half;
    std::memcpy(tok + 5, req.shared_token.data() + half * 8, 8);
    const bool ok = this->send_command_(rx, tok, sizeof(tok));
    mbedtls_platform_zeroize(tok + 5, 8);
    if (!ok) {
      this->finish_failed_(half == 0 ? "Could not write shared_key (1/2)."
                                     : "Could not write shared_key (2/2).");
      return;
    }
  }

  uint8_t mac_payload[3 + 6];
  mac_payload[0] = 0x06; mac_payload[1] = 0x01; mac_payload[2] = preset.shared_slot;
  std::memcpy(mac_payload + 3, req.esp_mac.data(), 6);
  if (!this->send_command_(rx, mac_payload, sizeof(mac_payload))) {
    this->finish_failed_("Could not update target lock MAC.");
    return;
  }

  {
    std::vector<uint8_t> fin = {0x0f, 0x52, 0x02, 0x02, 0x10, 0xFF, 0x05, 0x06};
    fin.insert(fin.end(), preset.finalize_tail,
               preset.finalize_tail + preset.finalize_tail_len);
    this->send_command_(rx, fin.data(), fin.size());
  }
  uint8_t finalize2[] = {0x0f, 0x53, 0x01, 0x06};
  this->send_command_(rx, finalize2, sizeof(finalize2));

  if (preset.enable_doorbell != nullptr) {
    this->send_command_(rx, preset.enable_doorbell, preset.enable_doorbell_len);
  }

  this->finish_success_(family, this->ctr_mode_.load());
}

}  // namespace switchbot_keypad_bridge
}  // namespace esphome
