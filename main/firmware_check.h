// Shelly Swiss Knife - is an uploaded file a firmware update for this tool?
// Copyright (c) 2026 Nanna Agesen. MIT licence, see LICENSE.
//
// Checked on the first bytes, before anything is written to flash. Pure code, no ESP-IDF,
// so the host tests can run it. Layout (ESP-IDF app image):
//   0   esp_image_header_t (24 bytes): magic 0xE9 at 0, chip_id (uint16 LE) at 12
//   24  first esp_image_segment_header_t (8 bytes)
//   32  esp_app_desc_t: magic 0xABCD5432 (uint32 LE), ..., version[32] at +16, project_name[32] at +48
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace fwcheck {

constexpr size_t NEED = 32 + 80;            // header + segment + app_desc up to the end of project_name
constexpr uint16_t CHIP_ESP32C3 = 5;
constexpr uint32_t APP_DESC_MAGIC = 0xABCD5432;

inline std::string cstr(const uint8_t *p, size_t max) {
  size_t n = 0;
  while (n < max && p[n]) n++;
  return std::string((const char *) p, n);
}

// Empty string = fine; otherwise why not. 'version' gets the file's version when it is ours.
inline std::string check(const uint8_t *d, size_t n, const char *project, std::string &version) {
  if (n < NEED) return "the file is too short to be a firmware";
  if (d[0] != 0xE9) return "not an ESP32 firmware file";
  uint16_t chip = d[12] | (d[13] << 8);
  if (chip != CHIP_ESP32C3) return "this firmware is for another chip (not ESP32-C3)";
  uint32_t magic = d[32] | (d[33] << 8) | (d[34] << 16) | ((uint32_t) d[35] << 24);
  if (magic != APP_DESC_MAGIC)
    return "this is the full image or a bootloader - for an update use the file ending in -update.bin";
  std::string name = cstr(d + 32 + 48, 32);
  if (name != project) return "this firmware is \"" + name + "\", not " + project;
  version = cstr(d + 32 + 16, 32);
  return "";
}

}  // namespace fwcheck
