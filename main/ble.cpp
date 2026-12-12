// Shelly Swiss Knife - Bluetooth: scanner, device table, event log, GATT jobs.
//
// The GATT jobs do what the Shelly app does, from Shelly's documented table
// (shelly.h): encryption is switched on by writing a 6-digit PIN to the
// Passkey characteristic over a bonded, encrypted link; the device then makes
// a random AES key, readable from the Encryption key characteristic. Learned
// on a real BLU Button1 (2026-12-12): the button drops the link the moment it
// takes the PIN (it restarts), and from then on asks for the PIN as a BLE
// passkey when anyone pairs with it.
#include "ble.h"

#include <cstdarg>
#include <cstring>
#include <deque>
#include <mutex>
#include <vector>

#include "bthome_crypt.h"
#include "bthome_decode.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "json.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs.h"
#include "shelly.h"

#include <map>

extern "C" void ble_store_config_init(void);

namespace ble {
namespace {

const char *TAG = "ble";
std::recursive_mutex mtx;
bool synced = false;
uint8_t own_addr_type = 0;

// ---- helpers ----------------------------------------------------------------
std::string mac_of(const ble_addr_t &a) {
  char s[18];
  snprintf(s, sizeof s, "%02X:%02X:%02X:%02X:%02X:%02X", a.val[5], a.val[4], a.val[3], a.val[2],
           a.val[1], a.val[0]);
  return s;
}
std::string hexs(const uint8_t *p, size_t n) {
  std::string s;
  char b[3];
  for (size_t i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", p[i]); s += b; }
  return s;
}
ble_uuid128_t uuid128(const char *s) {
  uint8_t b[16] = {0};
  bthome::parse_hex(s, b, 16);
  ble_uuid128_t u{};
  u.u.type = BLE_UUID_TYPE_128;
  for (int i = 0; i < 16; i++) u.value[i] = b[15 - i];   // NimBLE stores UUIDs little-endian
  return u;
}
const ble_uuid128_t U_SVC = uuid128(shelly::UUID_SERVICE);
const ble_uuid128_t U_PASSKEY = uuid128(shelly::UUID_PASSKEY);
const ble_uuid128_t U_KEY = uuid128(shelly::UUID_ENC_KEY);
const ble_uuid128_t U_RESET = uuid128(shelly::UUID_FACTORY_RESET);
int64_t now_ms() { return esp_timer_get_time() / 1000; }

// ---- device table -----------------------------------------------------------
struct Dev {
  ble_addr_t addr{};
  std::string mac, name, last;
  bool shelly = false, bthome = false, encrypted = false;
  uint16_t flags = 0, model = 0;
  bool have_model = false;
  int64_t seen = 0, flags_at = 0;
  int rssi = 0, battery = -1, packet = -1;
  uint32_t vctr = 0;   // verify: last counter accepted
  bool have_vctr = false;
  int vpacket = -1;
  int64_t bad_mic_at = 0;
};
std::vector<Dev> devs;
constexpr size_t MAX_DEVS = 40;

Dev *find_dev(const std::string &mac) {
  for (auto &d : devs)
    if (bthome::same_mac(d.mac, mac)) return &d;
  return nullptr;
}

// ---- event log ----------------------------------------------------------------
struct Ev {
  uint32_t id;
  int64_t ms;
  std::string mac, kind, text;
};
std::deque<Ev> evs;
uint32_t ev_seq = 0;
void event(const std::string &mac, const char *kind, const std::string &text) {
  evs.push_back({++ev_seq, now_ms(), mac, kind, text});
  while (evs.size() > 120) evs.pop_front();
}

// ---- names: the user's own labels, kept in NVS per MAC --------------------------
// A BLU device's advertised name is its model code (SBBT-002C on every
// Button1), so the tool keeps its own labels. Key = the MAC without colons.
std::map<std::string, std::string> names;
std::string nvs_key(const std::string &mac) {
  std::string k;
  for (char c : mac)
    if (c != ':') k += c;
  return k;
}
void load_names() {
  nvs_iterator_t it = nullptr;
  esp_err_t e = nvs_entry_find(NVS_DEFAULT_PART_NAME, "names", NVS_TYPE_STR, &it);
  nvs_handle_t h;
  bool open = nvs_open("names", NVS_READONLY, &h) == ESP_OK;
  while (e == ESP_OK && open) {
    nvs_entry_info_t info;
    nvs_entry_info(it, &info);
    char v[40] = {0};
    size_t n = sizeof v;
    if (nvs_get_str(h, info.key, v, &n) == ESP_OK && strlen(info.key) == 12) {
      std::string mac;
      for (int i = 0; i < 12; i += 2) {
        if (i) mac += ':';
        mac += info.key[i];
        mac += info.key[i + 1];
      }
      names[mac] = v;
    }
    e = nvs_entry_next(&it);
  }
  nvs_release_iterator(it);
  if (open) nvs_close(h);
}

// verify: decrypt one device's adverts with a given key
std::string verify_mac, verify_key;

// ---- the job ------------------------------------------------------------------
enum class Op { ENCRYPT, READ_KEY, RESET };
struct Job {
  bool running = false;
  std::string status = "idle";   // idle, running, done, failed
  Op op = Op::READ_KEY;
  std::string mac, key, error;
  ble_addr_t addr{};
  uint32_t pin = 0;
  bool pin_known = false;     // the device has (or will get) this PIN
  bool pin_sent = false, pin_written = false;
  bool reconnecting = false, retried_bond = false;
  int reconnects = 0;
  uint16_t conn = BLE_HS_CONN_HANDLE_NONE;
  uint16_t svc_start = 0, svc_end = 0, h_passkey = 0, h_key = 0, h_reset = 0;
  std::vector<std::string> log;
} job;
esp_timer_handle_t t_reconnect, t_readkey;

void jlog(const char *fmt, ...) {
  char b[200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(b, sizeof b, fmt, ap);
  va_end(ap);
  ESP_LOGI(TAG, "job: %s", b);
  std::lock_guard<std::recursive_mutex> l(mtx);
  job.log.push_back(b);
  if (job.log.size() > 40) job.log.erase(job.log.begin());
}

void start_scan();
int gap_event(struct ble_gap_event *ev, void *);

void finish(bool ok, const std::string &msg) {
  {
    std::lock_guard<std::recursive_mutex> l(mtx);
    if (!job.running) return;   // a job ends once: a late callback must not end it again
    job.running = false;
    job.status = ok ? "done" : "failed";
    if (!ok) job.error = msg;
  }
  jlog("%s%s", ok ? "" : "FAILED: ", msg.c_str());
  esp_timer_stop(t_readkey);
  esp_timer_stop(t_reconnect);
  if (job.conn != BLE_HS_CONN_HANDLE_NONE) ble_gap_terminate(job.conn, BLE_ERR_REM_USER_CONN_TERM);
  else start_scan();
}

void connect_now() {
  ble_gap_disc_cancel();
  int rc = ble_gap_connect(own_addr_type, &job.addr, 10000, nullptr, gap_event, nullptr);
  if (rc != 0) finish(false, "could not start the connection (rc " + std::to_string(rc) + ")");
}

void reconnect_cb(void *) {
  if (!job.running) return;
  jlog("reconnecting (%d)...", job.reconnects);
  connect_now();
}

// ---- GATT steps -------------------------------------------------------------------
int on_key(uint16_t, const struct ble_gatt_error *err, struct ble_gatt_attr *attr, void *) {
  if (err->status != 0) { finish(false, "reading the key failed (" + std::to_string(err->status) + ")"); return 0; }
  uint8_t k[16];
  uint16_t n = 0;
  ble_hs_mbuf_to_flat(attr->om, k, sizeof k, &n);
  if (n != 16) { finish(false, "the key is not 16 bytes"); return 0; }
  {
    std::lock_guard<std::recursive_mutex> l(mtx);
    job.key = hexs(k, 16);
    verify_mac = job.mac;   // prove it straight away: the next presses are decrypted
    verify_key = job.key;
    if (Dev *d = find_dev(job.mac)) { d->have_vctr = false; d->vpacket = -1; }
  }
  finish(true, "key read - press the device: every advert below should decrypt");
  return 0;
}

// Also the 3 s timer after a PIN write the device answered. If the device then
// restarts, the link goes and the timer is stopped (the disconnect event); the
// key is read after the reconnect's discovery instead. Found 2026-12-12 on a BLU
// Button1 that answered the write before restarting: the timer fired during the
// new discovery and read handle 0.
void read_key_cb(void *) {
  if (!job.running || job.conn == BLE_HS_CONN_HANDLE_NONE || job.h_key == 0) return;
  jlog("reading the encryption key...");
  int rc = ble_gattc_read(job.conn, job.h_key, on_key, nullptr);
  if (rc != 0) finish(false, "read failed to start (" + std::to_string(rc) + ")");
}

int on_pin(uint16_t, const struct ble_gatt_error *err, struct ble_gatt_attr *, void *) {
  if (err->status == BLE_HS_ENOTCONN) {
    job.pin_written = true;
    jlog("the device dropped the link as it took the PIN (it restarts to make its key)");
    return 0;   // the disconnect event reconnects
  }
  if (err->status != 0) { finish(false, "writing the PIN failed (" + std::to_string(err->status) + ")"); return 0; }
  job.pin_written = true;
  jlog("PIN written - encryption is ON. Waiting 3 s for the key...");
  esp_timer_start_once(t_readkey, 3000 * 1000);
  return 0;
}

int on_reset(uint16_t, const struct ble_gatt_error *err, struct ble_gatt_attr *, void *) {
  if (err->status != 0 && err->status != BLE_HS_ENOTCONN) {
    finish(false, "factory reset write failed (" + std::to_string(err->status) + ")");
    return 0;
  }
  ble_store_util_delete_peer(&job.addr);
  finish(true, "factory reset sent - the device restarts with default settings, unencrypted");
  return 0;
}

void after_discovery() {
  if (job.op == Op::RESET) {
    if (!job.h_reset) { finish(false, "this device has no factory-reset characteristic"); return; }
    uint8_t one = 1;
    jlog("sending factory reset...");
    if (int rc = ble_gattc_write_flat(job.conn, job.h_reset, &one, 1, on_reset, nullptr); rc != 0)
      finish(false, "write failed to start (" + std::to_string(rc) + ")");
    return;
  }
  if (!job.h_key || (job.op == Op::ENCRYPT && !job.h_passkey)) {
    finish(false, "the Shelly characteristics were not found");
    return;
  }
  if (job.op == Op::READ_KEY || job.pin_written) { read_key_cb(nullptr); return; }
  uint8_t le[4] = {(uint8_t) job.pin, (uint8_t) (job.pin >> 8), (uint8_t) (job.pin >> 16), (uint8_t) (job.pin >> 24)};
  jlog("writing PIN %06u...", (unsigned) job.pin);
  job.pin_sent = true;
  if (int rc = ble_gattc_write_flat(job.conn, job.h_passkey, le, 4, on_pin, nullptr); rc != 0)
    finish(false, "write failed to start (" + std::to_string(rc) + ")");
}

int on_chr(uint16_t, const struct ble_gatt_error *err, const struct ble_gatt_chr *c, void *) {
  if (err->status == 0) {
    if (ble_uuid_cmp(&c->uuid.u, &U_PASSKEY.u) == 0) job.h_passkey = c->val_handle;
    if (ble_uuid_cmp(&c->uuid.u, &U_KEY.u) == 0) job.h_key = c->val_handle;
    if (ble_uuid_cmp(&c->uuid.u, &U_RESET.u) == 0) job.h_reset = c->val_handle;
    return 0;
  }
  if (err->status == BLE_HS_EDONE) after_discovery();
  else finish(false, "characteristic discovery failed (" + std::to_string(err->status) + ")");
  return 0;
}

int on_svc(uint16_t, const struct ble_gatt_error *err, const struct ble_gatt_svc *s, void *) {
  if (err->status == 0) { job.svc_start = s->start_handle; job.svc_end = s->end_handle; return 0; }
  if (err->status != BLE_HS_EDONE) { finish(false, "service discovery failed (" + std::to_string(err->status) + ")"); return 0; }
  if (!job.svc_start) { finish(false, "no Shelly service - is this a Shelly BLU device?"); return 0; }
  if (int rc = ble_gattc_disc_all_chrs(job.conn, job.svc_start, job.svc_end, on_chr, nullptr); rc != 0)
    finish(false, "discovery failed to start (" + std::to_string(rc) + ")");
  return 0;
}

// ---- adverts ----------------------------------------------------------------------
void on_advert(const struct ble_gap_disc_desc &dd) {
  ble_hs_adv_fields f{};
  if (ble_hs_adv_parse_fields(&f, dd.data, dd.length_data) != 0) return;
  shelly::Mfg m = shelly::parse_mfg(f.mfg_data, f.mfg_data_len);
  bool bth = f.svc_data_uuid16 && f.svc_data_uuid16_len >= 3 && f.svc_data_uuid16[0] == 0xD2 &&
             f.svc_data_uuid16[1] == 0xFC;
  if (!m.shelly && !bth) return;

  std::lock_guard<std::recursive_mutex> l(mtx);
  std::string mac = mac_of(dd.addr);
  Dev *d = find_dev(mac);
  if (d == nullptr) {
    if (devs.size() >= MAX_DEVS) {
      size_t old = 0;
      for (size_t i = 1; i < devs.size(); i++)
        if (devs[i].seen < devs[old].seen) old = i;
      devs.erase(devs.begin() + old);
    }
    devs.push_back(Dev{});
    d = &devs.back();
    d->mac = mac;
  }
  d->addr = dd.addr;
  d->rssi = dd.rssi;
  d->seen = now_ms();
  if (f.name && f.name_len) d->name.assign((const char *) f.name, f.name_len);
  if (m.shelly) d->shelly = true;
  if (m.have_flags) { d->flags = m.flags; d->flags_at = now_ms(); }
  if (m.have_model) { d->model = m.model; d->have_model = true; }
  if (!bth) return;

  d->bthome = true;
  std::vector<uint8_t> svc(f.svc_data_uuid16 + 2, f.svc_data_uuid16 + f.svc_data_uuid16_len);
  d->encrypted = svc[0] & 0x01;
  if (!d->encrypted) {
    auto r = bthome::decode(svc);
    if (r.battery >= 0) d->battery = r.battery;
    if (r.packet != d->packet || r.packet < 0) {
      if (r.packet >= 0 || r.text != d->last) event(mac, "plain", r.text.empty() ? "(no data)" : r.text);
      d->packet = r.packet;
    }
    d->last = r.text;
    return;
  }
  if (verify_mac.empty() || !bthome::same_mac(verify_mac, mac)) {
    d->last = "encrypted";
    return;
  }
  std::vector<uint8_t> plain;
  uint32_t ctr = 0;
  auto res = bthome::decrypt(verify_key, mac, svc, plain, ctr);
  if (res != bthome::Result::OK) {
    if (now_ms() - d->bad_mic_at > 3000) {
      d->bad_mic_at = now_ms();
      event(mac, "error", std::string("does NOT decrypt with this key: ") + bthome::result_name(res));
    }
    return;
  }
  if (d->have_vctr && ctr <= d->vctr) return;   // the same advert again
  bool back = d->have_vctr && ctr < d->vctr;
  d->have_vctr = true;
  d->vctr = ctr;
  auto r = bthome::decode(plain);
  if (r.battery >= 0) d->battery = r.battery;
  d->last = "decrypted: " + r.text;
  if (back) event(mac, "error", "counter went back - played back?");
  if (r.packet != d->vpacket) {
    d->vpacket = r.packet;
    event(mac, "decrypted", "decrypted OK, counter " + std::to_string(ctr) + (r.text.empty() ? "" : ": " + r.text));
  }
}

// ---- GAP ------------------------------------------------------------------------------
bool auth_failed(int st) {
  return st >= BLE_HS_ERR_SM_PEER_BASE + BLE_SM_ERR_PASSKEY && st <= BLE_HS_ERR_SM_PEER_BASE + BLE_SM_ERR_CONFIRM_MISMATCH;
}

int gap_event(struct ble_gap_event *ev, void *) {
  switch (ev->type) {
    case BLE_GAP_EVENT_DISC:
      on_advert(ev->disc);
      return 0;
    case BLE_GAP_EVENT_DISC_COMPLETE:
      if (!job.running) start_scan();
      return 0;
    case BLE_GAP_EVENT_CONNECT:
      if (!job.running) { ble_gap_terminate(ev->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM); return 0; }
      if (ev->connect.status != 0) {
        if (job.reconnecting && ++job.reconnects <= 6) { esp_timer_start_once(t_reconnect, 1500 * 1000); return 0; }
        finish(false, job.reconnecting
                          ? "could not reconnect. Put the device in pairing mode again (hold > 10 s) and use Read key with PIN " + std::to_string(job.pin)
                          : "could not connect. Put the device in pairing mode first (hold its button > 10 s)");
        return 0;
      }
      job.conn = ev->connect.conn_handle;
      jlog("connected, pairing...");
      ble_gap_security_initiate(job.conn);
      return 0;
    case BLE_GAP_EVENT_ENC_CHANGE: {
      int st = ev->enc_change.status;
      if (st != 0) {
        if (auth_failed(st)) {
          finish(false, job.pin_known || job.pin_written
                            ? "the device refused the PIN - wrong PIN?"
                            : "the device is already encrypted: use Read key with its PIN, or factory-reset it");
          return 0;
        }
        ble_gap_conn_desc cd;
        if (!job.retried_bond && ble_gap_conn_find(job.conn, &cd) == 0) {
          job.retried_bond = true;
          jlog("pairing failed (%d) - forgetting the old bond and pairing anew", st);
          ble_store_util_delete_peer(&cd.peer_id_addr);
          ble_gap_security_initiate(job.conn);
          return 0;
        }
        finish(false, "pairing failed (" + std::to_string(st) + ")");
        return 0;
      }
      jlog("link encrypted, looking for the Shelly service...");
      job.svc_start = job.svc_end = job.h_passkey = job.h_key = job.h_reset = 0;
      if (int rc = ble_gattc_disc_svc_by_uuid(job.conn, &U_SVC.u, on_svc, nullptr); rc != 0)
        finish(false, "discovery failed to start (" + std::to_string(rc) + ")");
      return 0;
    }
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
      ble_sm_io io{};
      io.action = ev->passkey.params.action;
      if (io.action == BLE_SM_IOACT_INPUT) {
        bool known = job.pin_known || job.pin_written;
        io.passkey = known ? job.pin : 0;
        jlog("the device asks for its PIN: %s", known ? "giving it" : "none given, trying 000000");
      } else if (io.action == BLE_SM_IOACT_NUMCMP) {
        io.numcmp_accept = 1;
      } else {
        return 0;
      }
      ble_sm_inject_io(ev->passkey.conn_handle, &io);
      return 0;
    }
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
      ble_gap_conn_desc cd;
      if (ble_gap_conn_find(ev->repeat_pairing.conn_handle, &cd) == 0) ble_store_util_delete_peer(&cd.peer_id_addr);
      return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    case BLE_GAP_EVENT_DISCONNECT:
      job.conn = BLE_HS_CONN_HANDLE_NONE;
      esp_timer_stop(t_readkey);
      if (!job.running) { start_scan(); return 0; }
      if (job.op == Op::ENCRYPT && (job.pin_sent || job.pin_written) && job.key.empty()) {
        if (!job.pin_written) jlog("the link went right after the PIN - it is most likely set");
        job.pin_written = true;
        job.reconnecting = true;
        if (++job.reconnects <= 6) { esp_timer_start_once(t_reconnect, 1500 * 1000); return 0; }
      }
      finish(false, "the device disconnected (reason " + std::to_string(ev->disconnect.reason) + ")");
      return 0;
    default:
      return 0;
  }
}

void start_scan() {
  if (!synced || job.running) return;
  ble_gap_disc_params p{};
  p.passive = 0;   // the Shelly flags (pairing mode) are in the scan response
  p.filter_duplicates = 0;
  p.itvl = 0x60;   // 60 ms, half of it listening: the Wi-Fi AP shares the radio
  p.window = 0x30;
  int rc = ble_gap_disc(own_addr_type, BLE_HS_FOREVER, &p, gap_event, nullptr);
  if (rc != 0 && rc != BLE_HS_EALREADY) ESP_LOGE(TAG, "scan rc=%d", rc);
}

void on_sync() {
  ble_hs_util_ensure_addr(0);
  ble_hs_id_infer_auto(0, &own_addr_type);
  synced = true;
  start_scan();
}

void host_task(void *) {
  nimble_port_run();
  nimble_port_freertos_deinit();
}

std::string begin(Op op, const std::string &mac, uint32_t pin, bool pin_known) {
  {
  // never hold mtx while calling into NimBLE: its host task takes mtx in on_advert
  std::lock_guard<std::recursive_mutex> l(mtx);
  if (!synced) return "Bluetooth is not ready yet";
  if (job.running) return "another job is running";
  Dev *d = find_dev(mac);
  if (d == nullptr) return "device not seen - is it nearby?";
  job = Job{};
  job.running = true;
  job.status = "running";
  job.op = op;
  job.mac = d->mac;
  job.addr = d->addr;
  job.pin = pin;
  job.pin_known = pin_known;
  const char *what = op == Op::ENCRYPT ? "encrypt" : op == Op::READ_KEY ? "read key" : "factory reset";
  job.log.push_back(std::string(what) + " " + d->mac);
  bool pairing = (d->flags & shelly::FLAG_PAIRING) && now_ms() - d->flags_at < 5000;
  if (!pairing) job.log.push_back("not in pairing mode right now - works only if this tool is bonded with it");
  }
  connect_now();
  return "";
}

// digits only (a password manager may add spaces); exactly six of them
bool parse_pin(const std::string &s, uint32_t &pin) {
  std::string d;
  for (char c : s)
    if (c >= '0' && c <= '9') d += c;
  if (d.size() != 6) return false;
  pin = (uint32_t) atoi(d.c_str());
  return true;
}
std::string pin_error(const std::string &s) {
  return "the PIN must be 6 digits (received " + std::to_string(s.size()) + " characters)";
}

}  // namespace

// ---- public ----------------------------------------------------------------------------
void start() {
  load_names();
  esp_timer_create_args_t a{};
  a.callback = reconnect_cb;
  a.name = "reconnect";
  esp_timer_create(&a, &t_reconnect);
  a.callback = read_key_cb;
  a.name = "readkey";
  esp_timer_create(&a, &t_readkey);

  ESP_ERROR_CHECK(nimble_port_init());
  ble_hs_cfg.sync_cb = on_sync;
  ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
  ble_hs_cfg.sm_bonding = 1;
  ble_hs_cfg.sm_sc = 1;
  ble_hs_cfg.sm_mitm = 0;
  ble_hs_cfg.sm_io_cap = BLE_HS_IO_KEYBOARD_ONLY;   // so an encrypted device can ask for its PIN
  ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
  ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
  ble_store_config_init();
  nimble_port_freertos_init(host_task);
}

std::string start_encrypt(const std::string &mac, const std::string &new_pin) {
  uint32_t pin = 0;
  if (new_pin.empty()) pin = 100000 + esp_random() % 900000;
  else if (!parse_pin(new_pin, pin)) return pin_error(new_pin);
  return begin(Op::ENCRYPT, mac, pin, false);
}

std::string start_read_key(const std::string &mac, const std::string &pin_s) {
  uint32_t pin = 0;
  if (!parse_pin(pin_s, pin)) return pin_error(pin_s);
  return begin(Op::READ_KEY, mac, pin, true);
}

std::string start_factory_reset(const std::string &mac, const std::string &pin_s) {
  uint32_t pin = 0;
  bool known = !pin_s.empty();
  if (known && !parse_pin(pin_s, pin)) return pin_error(pin_s) + " - or leave it empty for an unencrypted device";
  return begin(Op::RESET, mac, pin, known);
}

std::string set_verify(const std::string &mac, const std::string &key_hex) {
  std::lock_guard<std::recursive_mutex> l(mtx);
  if (key_hex.empty()) { verify_mac.clear(); verify_key.clear(); return ""; }
  uint8_t k[16];
  if (!bthome::parse_hex(key_hex, k, 16)) return "the key must be 32 hex characters";
  Dev *d = find_dev(mac);
  if (d == nullptr) return "device not seen - is it nearby?";
  verify_mac = d->mac;
  verify_key = key_hex;
  d->have_vctr = false;
  d->vpacket = -1;
  event(d->mac, "info", "verifying with the given key - press the device");
  return "";
}

std::string set_name(const std::string &mac_in, const std::string &label_in) {
  uint8_t b[6];
  if (!bthome::parse_hex(mac_in, b, 6)) return "not a MAC address";
  char mac[18];
  snprintf(mac, sizeof mac, "%02X:%02X:%02X:%02X:%02X:%02X", b[0], b[1], b[2], b[3], b[4], b[5]);
  std::string label;
  for (char c : label_in)
    if ((unsigned char) c >= 0x20) label += c;
  if (label.size() > 32) return "at most 32 characters";
  nvs_handle_t h;
  if (nvs_open("names", NVS_READWRITE, &h) != ESP_OK) return "could not open storage";
  std::string k = nvs_key(mac);
  esp_err_t e = label.empty() ? nvs_erase_key(h, k.c_str()) : nvs_set_str(h, k.c_str(), label.c_str());
  if (e == ESP_ERR_NVS_NOT_FOUND) e = ESP_OK;
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  if (e != ESP_OK) return "could not save (" + std::to_string(e) + ")";
  std::lock_guard<std::recursive_mutex> l(mtx);
  if (label.empty()) names.erase(mac);
  else names[mac] = label;
  return "";
}

std::string names_json() {
  std::lock_guard<std::recursive_mutex> l(mtx);
  std::string o = "{";
  for (const auto &kv : names) o += (o.size() > 1 ? "," : "") + jstr(kv.first) + ":" + jstr(kv.second);
  return o + "}";
}

std::string forget_bonds() {
  if (job.running) return "a job is running";
  ble_store_clear();
  return "";
}

std::string devices_json() {
  std::lock_guard<std::recursive_mutex> l(mtx);
  int64_t t = now_ms();
  std::string o = "[";
  for (const auto &d : devs) {
    if (o.size() > 1) o += ",";
    const char *mn = d.have_model ? shelly::model_name(d.model) : nullptr;
    char model[24] = "";
    if (d.have_model && !mn) snprintf(model, sizeof model, "model 0x%04x", d.model);
    bool pairing = (d.flags & shelly::FLAG_PAIRING) && t - d.flags_at < 5000;
    auto nm = names.find(d.mac);
    o += "{\"mac\":" + jstr(d.mac) + ",\"label\":" + jstr(nm == names.end() ? "" : nm->second) +
         ",\"name\":" + jstr(d.name) + ",\"model\":" + jstr(mn ? mn : model) +
         ",\"rssi\":" + std::to_string(d.rssi) + ",\"age\":" + std::to_string((t - d.seen) / 1000) +
         ",\"shelly\":" + (d.shelly ? "true" : "false") + ",\"bthome\":" + (d.bthome ? "true" : "false") +
         ",\"encrypted\":" + (d.encrypted ? "true" : "false") + ",\"pairing\":" + (pairing ? "true" : "false") +
         ",\"battery\":" + std::to_string(d.battery) + ",\"verify\":" +
         (bthome::same_mac(verify_mac, d.mac) ? "true" : "false") + ",\"last\":" + jstr(d.last) + "}";
  }
  return o + "]";
}

std::string job_json() {
  std::lock_guard<std::recursive_mutex> l(mtx);
  char pin[8] = "";
  bool show_pin = job.op == Op::ENCRYPT && (job.pin_sent || job.pin_written);
  if (show_pin) snprintf(pin, sizeof pin, "%06u", (unsigned) job.pin);
  std::string o = "{\"status\":" + jstr(job.status) + ",\"mac\":" + jstr(job.mac) + ",\"op\":" +
                  jstr(job.op == Op::ENCRYPT ? "encrypt" : job.op == Op::READ_KEY ? "read_key" : "reset") +
                  ",\"pin\":" + jstr(pin) + ",\"key\":" + jstr(job.key) + ",\"error\":" + jstr(job.error) + ",\"log\":[";
  for (size_t i = 0; i < job.log.size(); i++) o += (i ? "," : "") + jstr(job.log[i]);
  return o + "]}";
}

std::string events_json(uint32_t since) {
  std::lock_guard<std::recursive_mutex> l(mtx);
  int64_t t = now_ms();
  std::string o = "{\"seq\":" + std::to_string(ev_seq) + ",\"events\":[";
  bool first = true;
  for (const auto &e : evs) {
    if (e.id <= since) continue;
    if (!first) o += ",";
    first = false;
    o += "{\"id\":" + std::to_string(e.id) + ",\"ago\":" + std::to_string((t - e.ms) / 1000) + ",\"mac\":" +
         jstr(e.mac) + ",\"kind\":" + jstr(e.kind) + ",\"text\":" + jstr(e.text) + "}";
  }
  return o + "]}";
}

}  // namespace ble
