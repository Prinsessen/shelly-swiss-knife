// Shelly BLU facts from Shelly's own BLE documentation
// (https://shelly-api-docs.shelly.cloud/docs-ble/common and the device pages).
#pragma once

#include <cstddef>
#include <cstdint>

namespace shelly {

// GATT, service and characteristics common to the BLU devices
static const char *const UUID_SERVICE = "de8a5aac-a99b-c315-0c80-60d4cbb51225";
static const char *const UUID_FACTORY_RESET = "b0a7e40f-2b87-49db-801c-eb3686a24bdb";  // write 1, bonded
static const char *const UUID_PASSKEY = "0ffb7104-860c-49ae-8989-1f946d5f6c03";        // uint32 LE 0-999999, bonded
static const char *const UUID_BEACON = "cb9e957e-952d-4761-a7e1-4416494a5bfa";         // 1 byte
static const char *const UUID_ENC_KEY = "eb0fb41b-af4b-4724-a6f9-974f55aba81a";        // 16 bytes, read bonded

struct Model {
  uint16_t id;
  const char *name;
  const char *code;
};

static const Model MODELS[] = {
    {0x0001, "BLU Button1", "SBBT-002C"},
    {0x0002, "BLU Door/Window", "SBDW-002C"},
    {0x0003, "BLU H&T", "SBHT-003C"},
    {0x0005, "BLU Motion", "SBMO-003Z"},
    {0x0006, "BLU Wall Switch 4", "SBBT-004CEU"},
    {0x0007, "BLU RC Button 4", "SBBT-004CUS"},
    {0x0008, "BLU TRV", "SBTR-001AEU"},
    {0x0009, "BLU Remote", "SBRC-005B"},
    {0x000B, "BLU Weather Station", "SBWS-90CM"},
    {0x000C, "BLU H&T Display ZB", "SBHT-103C"},
};

inline const char *model_name(uint16_t id) {
  for (const auto &m : MODELS)
    if (m.id == id) return m.name;
  return nullptr;
}

// Flags block (0x01) bits
constexpr uint16_t FLAG_DISCOVERABLE = 0x01;
constexpr uint16_t FLAG_AUTH = 0x02;
constexpr uint16_t FLAG_RPC = 0x04;
constexpr uint16_t FLAG_BUZZER = 0x08;
constexpr uint16_t FLAG_PAIRING = 0x10;

struct Mfg {
  bool shelly = false;
  bool have_flags = false;
  uint16_t flags = 0;
  bool have_model = false;
  uint16_t model = 0;
};

// Manufacturer data as NimBLE hands it over: company id (A9 0B) first, then
// blocks of type + fixed-length payload: 0x01 flags (2), 0x0A MAC (6),
// 0x0B model (2). An unknown block type ends the walk.
inline Mfg parse_mfg(const uint8_t *p, size_t n) {
  Mfg m;
  if (p == nullptr || n < 2 || p[0] != 0xA9 || p[1] != 0x0B) return m;
  m.shelly = true;
  for (size_t i = 2; i < n;) {
    uint8_t t = p[i];
    size_t l = t == 0x01 ? 2 : t == 0x0A ? 6 : t == 0x0B ? 2 : 0;
    if (l == 0 || i + 1 + l > n) break;
    if (t == 0x01) { m.flags = p[i + 1] | (p[i + 2] << 8); m.have_flags = true; }
    if (t == 0x0B) { m.model = p[i + 1] | (p[i + 2] << 8); m.have_model = true; }
    i += 1 + l;
  }
  return m;
}

}  // namespace shelly
