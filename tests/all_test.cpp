// Host test for main/bthome_crypt.h, bthome_decode.h and shelly.h (run.sh).
// bthome-ble tests/test_parser_v2.py (key 231d..., MAC 54:48:E6:8F:80:A5), plus
// one button advert made with Python's cryptography AESCCM and a TEST key
// (000102..0f) on a made-up MAC 11:22:33:44:55:66.
#include "../main/bthome_crypt.h"
#include "../main/bthome_decode.h"
#include "../main/shelly.h"
#include "../main/firmware_check.h"
#include <fstream>
#include <iterator>
#include <cstdio>
#include <cstdlib>

static int fails = 0, passes = 0;
#define CHECK(cond, what) do { if (cond) { passes++; } else { fails++; std::printf("FAIL: %s\n", what); } } while (0)

static std::vector<uint8_t> hex(const char *s) {
  std::vector<uint8_t> v;
  for (size_t i = 0; s[i] && s[i + 1]; i += 2)
    v.push_back((uint8_t) ((bthome::hexval(s[i]) << 4) | bthome::hexval(s[i + 1])));
  return v;
}

int main() {
  using bthome::Result;
  const std::string K = "231d39c1d7cc1ab1aee224cd096db932", M = "54:48:E6:8F:80:A5";
  std::vector<uint8_t> plain;
  uint32_t ctr = 0;

  // bthome.io worked example: temperature 25.06, humidity 50.55, counter 1122867
  auto io = hex("41e445f3c9962b332211006c7c4519");
  CHECK(bthome::decrypt(K, M, io, plain, ctr) == Result::OK, "bthome.io example decrypts");
  CHECK(plain == hex("4002ca0903bf13"), "bthome.io plaintext = 02ca09 03bf13, flag cleared");
  CHECK(ctr == 1122867, "bthome.io counter 1122867");

  // bthome-ble test_bindkey_correct: same values, other counter
  auto t1 = hex("41a47266c95f730011223378237214");
  CHECK(bthome::decrypt(K, M, t1, plain, ctr) == Result::OK, "bthome-ble vector decrypts");
  CHECK(plain == hex("4002ca0903bf13"), "bthome-ble plaintext");
  CHECK(ctr == 0x33221100u, "bthome-ble counter little-endian");

  // bthome-ble test_increasing_encryption_counter
  auto t3 = hex("413e932cc7175f34221100553876af");
  CHECK(bthome::decrypt(K, M, t3, plain, ctr) == Result::OK && ctr == 1122868, "next counter 1122868");

  // what must fail
  CHECK(bthome::decrypt("814aac74c4f17b6c1581e1ab87816b99", M, io, plain, ctr) == Result::BAD_MIC,
        "wrong key is rejected (bthome-ble test_bindkey_wrong)");
  CHECK(bthome::decrypt(K, "54:48:E6:8F:80:A6", io, plain, ctr) == Result::BAD_MIC,
        "another MAC sending the same bytes is rejected (MAC is in the nonce)");
  auto bad = io; bad[3] ^= 0x01;
  CHECK(bthome::decrypt(K, M, bad, plain, ctr) == Result::BAD_MIC, "one flipped ciphertext bit is rejected");
  bad = io; bad[8] ^= 0x01;
  CHECK(bthome::decrypt(K, M, bad, plain, ctr) == Result::BAD_MIC, "a changed counter is rejected");
  CHECK(bthome::decrypt(K, M, hex("41332211006c7c4519"), plain, ctr) == Result::TOO_SHORT, "no ciphertext = too short");
  auto mi = io; mi[0] |= 0x02;
  CHECK(bthome::decrypt(K, M, mi, plain, ctr) == Result::MAC_INCLUDED, "MAC-included flag refused");
  CHECK(bthome::decrypt("231d", M, io, plain, ctr) == Result::BAD_KEY, "short key refused");
  CHECK(bthome::decrypt("REPLACE_WITH_KEY_FROM_SHELLY_APP_", M, io, plain, ctr) == Result::BAD_KEY,
        "a placeholder is no key");

  // a button advert (test key): packet 42, battery 100, press
  auto btn = hex("4537c62cf96a7f31010000a9db039c");
  CHECK(bthome::decrypt("000102030405060708090a0b0c0d0e0f", "11:22:33:44:55:66", btn, plain, ctr) == Result::OK,
        "button advert decrypts, MAC case does not matter");
  CHECK(plain == hex("44002a01643a01"), "button plaintext: packet 42, battery 100, press");
  CHECK(ctr == 305, "button counter 305");

  // replay guard
  CHECK(bthome::counter_is_new(false, 0, 5), "first advert after boot with no stored counter");
  CHECK(bthome::counter_is_new(true, 305, 306), "higher counter is new");
  CHECK(!bthome::counter_is_new(true, 305, 305), "same counter = same advert again");
  CHECK(!bthome::counter_is_new(true, 305, 300), "lower counter = played back");

  CHECK(bthome::same_mac("AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"), "MAC compare ignores case");
  CHECK(!bthome::same_mac("11:22:33:44:55:66", "11:22:33:44:55:67"), "MAC compare");


  // --- BTHome decoder -------------------------------------------------------
  {
    auto d = bthome::decode(hex("40000701643a01"));   // a BLU Button1 press
    CHECK(d.packet == 7 && d.battery == 100, "button: packet 7, battery 100");
    CHECK(d.buttons.size() == 1 && d.buttons[0] == 1, "button: one press");
    CHECK(d.text == "battery 100 %, button press", "button text");
  }
  {
    auto d = bthome::decode(hex("40000501642e3245e100"));
    CHECK(d.text == "battery 100 %, humidity 50 %, temperature 22.5 \xc2\xb0" "C", "H&T: 0x2E humidity, 0x45 temperature 0.1");
  }
  {
    auto d = bthome::decode(hex("4045f6ff"));
    CHECK(d.text == "temperature -1.0 \xc2\xb0" "C", "signed 0.1 temperature below zero");
  }
  {
    auto d = bthome::decode(hex("4002ca0903bf13"));   // the bthome.io example
    CHECK(d.text == "temperature 25.06 \xc2\xb0" "C, humidity 50.55 %", "0x02/0x03 at 0.01");
  }
  {
    auto d = bthome::decode(hex("4000013a013a003a023a00"));   // a Wall Switch 4: four buttons
    CHECK(d.buttons.size() == 4 && d.buttons[2] == 2, "four 0x3A objects in order");
    CHECK(d.text == "button press, button double", "only the pressed buttons in the text");
  }
  {
    auto d = bthome::decode(hex("400164ee0102"));   // unknown 0xEE stops the walk
    CHECK(d.text == "battery 100 %, raw ee0102", "unknown object: rest as raw hex");
  }
  {
    auto d = bthome::decode(hex("4001"));   // value cut off
    CHECK(d.text == "raw 01", "truncated object is raw, not read past the end");
  }
  {
    auto d = bthome::decode(hex("40f100000114"));   // firmware 0x14010000 little-endian
    CHECK(d.text == "firmware 20.1.0.0", "firmware u32 major.minor.patch.rc");
  }

  // --- Shelly manufacturer data --------------------------------------------
  {
    const uint8_t a[] = {0xA9, 0x0B, 0x01, 0x10, 0x00, 0x0B, 0x01, 0x00};
    auto m = shelly::parse_mfg(a, sizeof a);
    CHECK(m.shelly && m.have_flags && (m.flags & shelly::FLAG_PAIRING), "pairing flag (bit 4)");
    CHECK(m.have_model && m.model == 1 && std::string(shelly::model_name(1)) == "BLU Button1", "model 0x0001 = BLU Button1");
  }
  {
    const uint8_t a[] = {0xA9, 0x0B, 0x01, 0x01, 0x00, 0x0A, 1, 2, 3, 4, 5, 6, 0x0B, 0x03, 0x00};
    auto m = shelly::parse_mfg(a, sizeof a);
    CHECK(m.have_flags && !(m.flags & shelly::FLAG_PAIRING) && m.model == 3, "MAC block skipped, H&T model, not pairing");
  }
  {
    const uint8_t a[] = {0x4C, 0x00, 0x01, 0x10, 0x00};
    CHECK(!shelly::parse_mfg(a, sizeof a).shelly, "another company id is not Shelly");
    const uint8_t b[] = {0xA9, 0x0B, 0x01, 0x10};
    CHECK(!shelly::parse_mfg(b, sizeof b).have_flags, "flags cut off are not read");
  }

  // --- firmware update file check ------------------------------------------
  {
    auto img = [](uint8_t magic, uint16_t chip, uint32_t desc, const char *ver, const char *name) {
      std::vector<uint8_t> d(fwcheck::NEED + 16, 0);
      d[0] = magic;
      d[12] = chip & 0xff, d[13] = chip >> 8;
      for (int i = 0; i < 4; i++) d[32 + i] = (desc >> (8 * i)) & 0xff;
      std::memcpy(&d[32 + 16], ver, std::strlen(ver));
      std::memcpy(&d[32 + 48], name, std::strlen(name));
      return d;
    };
    std::string v;
    auto ok = img(0xE9, 5, 0xABCD5432, "9.8.7", "shelly-swiss-knife");
    CHECK(fwcheck::check(ok.data(), ok.size(), "shelly-swiss-knife", v).empty() && v == "9.8.7", "our update file passes, version read");
    CHECK(!fwcheck::check(ok.data(), fwcheck::NEED - 1, "shelly-swiss-knife", v).empty(), "too short refused");
    auto e = img(0x00, 5, 0xABCD5432, "1", "shelly-swiss-knife");
    CHECK(fwcheck::check(e.data(), e.size(), "shelly-swiss-knife", v).find("not an ESP32") == 0, "no 0xE9 = not a firmware");
    e = img(0xE9, 0, 0xABCD5432, "1", "shelly-swiss-knife");
    CHECK(fwcheck::check(e.data(), e.size(), "shelly-swiss-knife", v).find("another chip") != std::string::npos, "ESP32 (chip 0) refused");
    e = img(0xE9, 5, 0x50, "1", "shelly-swiss-knife");
    CHECK(fwcheck::check(e.data(), e.size(), "shelly-swiss-knife", v).find("-update.bin") != std::string::npos, "full image / bootloader points to -update.bin");
    e = img(0xE9, 5, 0xABCD5432, "1", "blu-keytool");
    CHECK(fwcheck::check(e.data(), e.size(), "shelly-swiss-knife", v).find("blu-keytool") != std::string::npos, "another project refused by name");
    // the real files of a build, when run.sh is given its directory (BUILD=...)
    if (const char *b = std::getenv("BUILD")) {
      auto rd = [](const std::string &f) { std::ifstream i(f, std::ios::binary); return std::vector<uint8_t>(std::istreambuf_iterator<char>(i), {}); };
      auto app = rd(std::string(b) + "/shelly-swiss-knife.bin"), bl = rd(std::string(b) + "/bootloader/bootloader.bin");
      CHECK(!app.empty() && fwcheck::check(app.data(), app.size(), "shelly-swiss-knife", v).empty(), "real app image passes");
      std::printf("  real app image version %s\n", v.c_str());
      CHECK(!bl.empty() && fwcheck::check(bl.data(), bl.size(), "shelly-swiss-knife", v).find("-update.bin") != std::string::npos,
            "real bootloader (= start of the full image) refused");
    }
  }

  std::printf("%d pass, %d fail\n", passes, fails);
  return fails ? 1 : 0;
}
