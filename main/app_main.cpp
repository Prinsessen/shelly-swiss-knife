// Shelly Swiss Knife - a pocket tool for Shelly BLU devices (ESP32-C3).
// Copyright (c) 2026 Nanna Agesen. MIT licence, see LICENSE.
#include "ble.h"
#include "nvs_flash.h"
#include "web.h"

extern "C" void app_main() {
  esp_err_t r = nvs_flash_init();
  if (r == ESP_ERR_NVS_NO_FREE_PAGES || r == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    nvs_flash_erase();
    nvs_flash_init();
  }
  web::start();
  ble::start();
}
