// BTHome v2 decryption (AES-CCM) and replay guard.
//
// Encrypted BTHome v2 service data (UUID 0xFCD2), as https://bthome.io/encryption/
// and the bthome-ble reference parser define it:
//
//   d[0]            device info byte, bit 0 = encrypted, bit 1 = MAC included
//   d[1 .. n-9]     AES-CCM ciphertext of the usual TLV objects
//   d[n-8 .. n-5]   counter, uint32 little-endian, rises with every advert
//   d[n-4 .. n-1]   MIC (4 bytes)
//
//   nonce (13) = MAC in address order (6) + D2 FC (2) + device info (1)
//                + the counter bytes as sent (4)
//   key 16 bytes, MIC 4 bytes, no associated data in v2 (v1 had 0x11).
//
// Free of ESP-IDF APIs other than mbedtls, so tests/run.sh compiles it on a PC
// against the same mbedtls the firmware uses.
#pragma once

#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "mbedtls/ccm.h"

namespace bthome {

enum class Result { OK, TOO_SHORT, MAC_INCLUDED, BAD_KEY, BAD_MIC };

inline const char *result_name(Result r) {
  switch (r) {
    case Result::OK:           return "ok";
    case Result::TOO_SHORT:    return "too short";
    case Result::MAC_INCLUDED: return "MAC-included adverts not supported";
    case Result::BAD_KEY:      return "bad key";
    case Result::BAD_MIC:      return "MIC does not match (wrong key or forged)";
  }
  return "?";
}

inline int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  c = (char) std::tolower((unsigned char) c);
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

// "aa:bb:..." or "AABB..." -> bytes; false unless exactly `len` bytes.
inline bool parse_hex(const std::string &s, uint8_t *out, size_t len) {
  size_t k = 0;
  int hi = -1;
  for (char c : s) {
    if (c == ':' || c == '-' || c == ' ') continue;
    int v = hexval(c);
    if (v < 0) return false;
    if (hi < 0) { hi = v; continue; }
    if (k >= len) return false;
    out[k++] = (uint8_t) ((hi << 4) | v);
    hi = -1;
  }
  return hi < 0 && k == len;
}

inline bool same_mac(const std::string &a, const std::string &b) {
  uint8_t x[6], y[6];
  return parse_hex(a, x, 6) && parse_hex(b, y, 6) && std::memcmp(x, y, 6) == 0;
}

// svc = the service data after the UUID (svc[0] = device info).
// On OK: plain = device info (bit 0 cleared) + the decrypted TLVs, so the
// gateway's TLV walker reads it from index 1 exactly like a plain advert.
inline Result decrypt(const std::string &key_hex, const std::string &mac_str,
                      const std::vector<uint8_t> &svc, std::vector<uint8_t> &plain,
                      uint32_t &counter) {
  uint8_t key[16], mac[6];
  if (!parse_hex(key_hex, key, 16) || !parse_hex(mac_str, mac, 6)) return Result::BAD_KEY;
  const size_t n = svc.size();
  if (n < 1 + 1 + 4 + 4) return Result::TOO_SHORT;
  if (svc[0] & 0x02) return Result::MAC_INCLUDED;

  const size_t clen = n - 1 - 8;
  const uint8_t *ct  = svc.data() + 1;
  const uint8_t *cnt = svc.data() + n - 8;
  const uint8_t *mic = svc.data() + n - 4;
  counter = (uint32_t) cnt[0] | ((uint32_t) cnt[1] << 8) | ((uint32_t) cnt[2] << 16) |
            ((uint32_t) cnt[3] << 24);

  uint8_t nonce[13];
  std::memcpy(nonce, mac, 6);
  nonce[6] = 0xD2;
  nonce[7] = 0xFC;
  nonce[8] = svc[0];
  std::memcpy(nonce + 9, cnt, 4);

  std::vector<uint8_t> out(clen);
  mbedtls_ccm_context ctx;
  mbedtls_ccm_init(&ctx);
  int rc = mbedtls_ccm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (rc == 0)
    rc = mbedtls_ccm_auth_decrypt(&ctx, clen, nonce, sizeof nonce, nullptr, 0, ct, out.data(),
                                  mic, 4);
  mbedtls_ccm_free(&ctx);
  std::memset(key, 0, sizeof key);
  if (rc != 0) return Result::BAD_MIC;

  plain.clear();
  plain.push_back((uint8_t) (svc[0] & ~0x01));
  plain.insert(plain.end(), out.begin(), out.end());
  return Result::OK;
}

// Replay guard: an advert counts only if its counter is above the last one
// accepted from that button. Equal = the same advert again (a press is sent
// many times); lower = an old advert played back.
inline bool counter_is_new(bool have_last, uint32_t last, uint32_t now) {
  return !have_last || now > last;
}

}  // namespace bthome
