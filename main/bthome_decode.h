// BTHome v2 object decoder for the sniffer view: turns the TLV objects of a
// (plain or decrypted) advert into readable text. Object table from
// https://bthome.io/format/ and Shelly's BLE docs; an object it does not know
// ends the walk and the rest is shown as hex, because BTHome has no length
// field and a guess would misread everything after it.
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace bthome {

struct Obj {
  uint8_t id;
  uint8_t len;      // bytes of value
  bool sgn;         // signed
  float scale;
  const char *name;
  const char *unit;
};

// Kept to the objects whose size is certain; binary sensors are 1 byte.
static const Obj OBJS[] = {
    {0x00, 1, false, 1, "packet", ""},
    {0x01, 1, false, 1, "battery", "%"},
    {0x02, 2, true, 0.01f, "temperature", "\xc2\xb0" "C"},
    {0x03, 2, false, 0.01f, "humidity", "%"},
    {0x04, 3, false, 0.01f, "pressure", "hPa"},
    {0x05, 3, false, 0.01f, "illuminance", "lx"},
    {0x08, 2, true, 0.01f, "dew point", "\xc2\xb0" "C"},
    {0x09, 1, false, 1, "count", ""},
    {0x0A, 3, false, 0.001f, "energy", "kWh"},
    {0x0B, 3, false, 0.01f, "power", "W"},
    {0x0C, 2, false, 0.001f, "voltage", "V"},
    {0x0F, 1, false, 1, "generic", ""},
    {0x10, 1, false, 1, "power on", ""},
    {0x11, 1, false, 1, "opening", ""},
    {0x12, 2, false, 1, "CO2", "ppm"},
    {0x15, 1, false, 1, "battery low", ""},
    {0x1A, 1, false, 1, "door", ""},
    {0x20, 1, false, 1, "moisture", ""},
    {0x21, 1, false, 1, "motion", ""},
    {0x2C, 1, false, 1, "vibration", ""},
    {0x2D, 1, false, 1, "window", ""},
    {0x2E, 1, false, 1, "humidity", "%"},
    {0x2F, 1, false, 1, "moisture", "%"},
    {0x3A, 1, false, 1, "button", ""},
    {0x3C, 2, false, 1, "dimmer", ""},
    {0x3F, 2, true, 0.1f, "rotation", "\xc2\xb0"},
    {0x40, 2, false, 1, "distance", "mm"},
    {0x45, 2, true, 0.1f, "temperature", "\xc2\xb0" "C"},
    {0x4A, 2, false, 0.1f, "voltage", "V"},
    {0xF0, 2, false, 1, "device type", ""},
    {0xF1, 4, false, 1, "firmware", ""},
    {0xF2, 3, false, 1, "firmware", ""},
};

inline const Obj *find_obj(uint8_t id) {
  for (const auto &o : OBJS)
    if (o.id == id) return &o;
  return nullptr;
}

inline const char *button_event(unsigned v) {
  switch (v) {
    case 0x00: return "none";
    case 0x01: return "press";
    case 0x02: return "double";
    case 0x03: return "triple";
    case 0x04: return "long";
    case 0x05: return "long double";
    case 0x06: return "long triple";
    case 0x80: return "hold";
    case 0xFE: return "hold";
    default: return "?";
  }
}

struct Decoded {
  int packet = -1;        // 0x00, -1 = none
  int battery = -1;
  std::vector<int> buttons;   // every 0x3A in order (a Wall Switch 4 sends four)
  std::string text;       // "battery 100 %, button press"
};

// d = device info byte + objects (plain advert, or decrypt()'s output)
inline Decoded decode(const std::vector<uint8_t> &d) {
  Decoded r;
  char b[64];
  size_t i = 1;
  auto add = [&](const std::string &s) {
    if (!r.text.empty()) r.text += ", ";
    r.text += s;
  };
  while (i < d.size()) {
    const Obj *o = find_obj(d[i]);
    if (o == nullptr || i + 1 + o->len > d.size()) {
      std::string rest;
      for (size_t k = i; k < d.size(); k++) {
        snprintf(b, sizeof b, "%02x", d[k]);
        rest += b;
      }
      add("raw " + rest);
      break;
    }
    uint32_t u = 0;
    for (int k = 0; k < o->len; k++) u |= (uint32_t) d[i + 1 + k] << (8 * k);
    int32_t v = (int32_t) u;
    if (o->sgn && o->len < 4 && (u & (1u << (8 * o->len - 1)))) v = (int32_t) (u | (~0u << (8 * o->len)));
    if (o->id == 0x00) {
      r.packet = (int) u;   // shown in its own column, not in the text
    } else if (o->id == 0x3A) {
      r.buttons.push_back((int) u);
      if (u != 0) add(std::string("button ") + button_event(u));
    } else if (o->id == 0x3C) {
      snprintf(b, sizeof b, "dimmer %s %u", (u & 0xFF) == 1 ? "left" : (u & 0xFF) == 2 ? "right" : "?",
               (unsigned) (u >> 8));
      add(b);
    } else if (o->id == 0xF1) {
      snprintf(b, sizeof b, "firmware %u.%u.%u.%u", (unsigned) (u >> 24), (unsigned) ((u >> 16) & 0xFF),
               (unsigned) ((u >> 8) & 0xFF), (unsigned) (u & 0xFF));
      add(b);
    } else if (o->id == 0xF2) {
      snprintf(b, sizeof b, "firmware %u.%u.%u", (unsigned) (u >> 16), (unsigned) ((u >> 8) & 0xFF),
               (unsigned) (u & 0xFF));
      add(b);
    } else if (o->id == 0xF0) {
      snprintf(b, sizeof b, "device type 0x%04x", (unsigned) u);
      add(b);
    } else {
      if (o->id == 0x01) r.battery = (int) u;
      if (o->scale == 1) snprintf(b, sizeof b, "%s %ld%s%s", o->name, (long) v, *o->unit ? " " : "", o->unit);
      else {
        double x = v * (double) o->scale;
        int dec = o->scale >= 0.1f ? 1 : o->scale >= 0.01f ? 2 : 3;
        snprintf(b, sizeof b, "%s %.*f%s%s", o->name, dec, x, *o->unit ? " " : "", o->unit);
      }
      add(b);
    }
    i += 1 + o->len;
  }
  return r;
}

}  // namespace bthome
