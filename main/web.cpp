// Shelly Swiss Knife - Wi-Fi, captive DNS and the web page + API.
//
// The tool always makes its own Wi-Fi (WPA2): join it from a phone and the
// page opens by itself (every DNS name answers with the tool's address, every
// unknown URL redirects to the page).
//
// Since 0.3.0 it can also join a home Wi-Fi at the same time (AP + STA), so a
// computer on the home network can open the page - and copy the long keys -
// at http://shelly-swiss-knife.local/ or its IP. From the home network the
// page asks for a login (HTTP Basic, any user name, the tool's own Wi-Fi
// password), and joining one is refused while that password is the default.
#include "web.h"

#include <algorithm>
#include <cstring>
#include <string>

#include "ble.h"
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "driver/gpio.h"
#include "esp_ota_ops.h"
#include "firmware_check.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "json.h"
#include "lwip/sockets.h"
#include "mbedtls/base64.h"
#include "mdns.h"
#include "nvs.h"

extern const char index_html_start[] asm("_binary_index_html_start");
extern const char index_html_end[] asm("_binary_index_html_end");

namespace web {
namespace {

const char *TAG = "web";
const char *DEFAULT_PASSWORD = "swissknife";
const char *HOSTNAME = "shelly-swiss-knife";
std::string ssid, ap_pw, home_ssid, home_pw, home_ip;
bool home_connected = false;
esp_timer_handle_t t_retry;

std::string nvs_str(const char *key) {
  nvs_handle_t h;
  char b[65] = {0};
  size_t n = sizeof b;
  if (nvs_open("ssk", NVS_READONLY, &h) == ESP_OK) {
    if (nvs_get_str(h, key, b, &n) != ESP_OK) b[0] = 0;
    nvs_close(h);
  }
  return b;
}

esp_err_t nvs_put(const char *key, const std::string &v) {
  nvs_handle_t h;
  esp_err_t e = nvs_open("ssk", NVS_READWRITE, &h);
  if (e != ESP_OK) return e;
  e = v.empty() ? nvs_erase_key(h, key) : nvs_set_str(h, key, v.c_str());
  if (e == ESP_ERR_NVS_NOT_FOUND) e = ESP_OK;
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  return e;
}

// ---- captive DNS on the tool's own Wi-Fi: every A query answers 192.168.4.1 ----
void dns_task(void *) {
  int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(53);
  a.sin_addr.s_addr = inet_addr("192.168.4.1");   // not on the home network
  if (bind(s, (sockaddr *) &a, sizeof a) != 0) { ESP_LOGE(TAG, "dns bind failed"); vTaskDelete(nullptr); }
  uint8_t buf[512];
  for (;;) {
    sockaddr_in from{};
    socklen_t fl = sizeof from;
    int n = recvfrom(s, buf, sizeof buf - 16, 0, (sockaddr *) &from, &fl);
    if (n < 12) continue;
    if (buf[2] & 0x80) continue;   // a response, not a query
    int i = 12;
    while (i < n && buf[i] != 0) i += buf[i] + 1;
    if (i + 5 > n) continue;
    uint16_t qtype = (buf[i + 1] << 8) | buf[i + 2];
    int qend = i + 5;
    buf[2] = 0x84;   // response, authoritative
    buf[3] = 0x00;
    buf[6] = 0; buf[7] = qtype == 1 ? 1 : 0;
    buf[8] = buf[9] = buf[10] = buf[11] = 0;
    int len = qend;
    if (qtype == 1) {
      const uint8_t ans[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 4, 1};
      memcpy(buf + qend, ans, sizeof ans);
      len += sizeof ans;
    }
    sendto(s, buf, len, 0, (sockaddr *) &from, fl);
  }
}

// ---- home Wi-Fi (station) ---------------------------------------------------------
// While a phone or laptop is on our own Wi-Fi the tool does not look for the home network:
// a scan takes the radio off our channel for a second or two, and phones drop a hotspot that
// keeps vanishing. Retries back off from 10 s to 5 min; a wrong password stops them.
int ap_clients = 0;
int sta_failures = 0;
std::string home_error;
void retry_cb(void *) {
  if (ap_clients > 0) {   // try again later, when nobody is using our own Wi-Fi
    esp_timer_start_once(t_retry, 30 * 1000 * 1000);
    return;
  }
  esp_wifi_connect();
}
const char *reason_text(int r) {
  switch (r) {
    case WIFI_REASON_NO_AP_FOUND: return "network not found (the tool sees 2.4 GHz only)";
    case WIFI_REASON_AUTH_FAIL:
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_802_1X_AUTH_FAILED:
    case WIFI_REASON_CONNECTION_FAIL: return "wrong password?";
    case WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY:
    case WIFI_REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD: return "security not supported (WPA2/WPA3-personal needed)";
    case WIFI_REASON_ASSOC_FAIL:
    case WIFI_REASON_AUTH_EXPIRE: return "the access point refused (MAC filter?)";
    default: return "disconnected";
  }
}

void on_wifi(void *, esp_event_base_t base, int32_t id, void *data) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
    esp_wifi_connect();
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    auto *e = (wifi_event_sta_disconnected_t *) data;
    bool was = home_connected;
    home_connected = false;
    home_ip.clear();
    if (!was) sta_failures++;
    home_error = std::string(reason_text(e->reason)) + " (reason " + std::to_string(e->reason) + ")";
    printf("Home Wi-Fi \"%s\": %s, attempt %d\n", home_ssid.c_str(), home_error.c_str(), sta_failures);
    bool wrong_pw = e->reason == WIFI_REASON_AUTH_FAIL || e->reason == WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT ||
                    e->reason == WIFI_REASON_HANDSHAKE_TIMEOUT;
    if (wrong_pw && sta_failures >= 3) {
      home_error += " - stopped trying; check the password under Settings";
      printf("Home Wi-Fi: stopped trying.\n");
      return;
    }
    int s = sta_failures <= 3 ? 10 : sta_failures <= 6 ? 60 : 300;
    esp_timer_start_once(t_retry, (uint64_t) s * 1000 * 1000);
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
    ap_clients++;
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
    if (ap_clients > 0) ap_clients--;
  } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    auto *e = (ip_event_got_ip_t *) data;
    char b[16];
    snprintf(b, sizeof b, IPSTR, IP2STR(&e->ip_info.ip));
    home_ip = b;
    home_connected = true;
    sta_failures = 0;
    home_error.clear();
    ESP_LOGI(TAG, "home Wi-Fi: %s", b);
    printf("Home Wi-Fi \"%s\": http://%s/  or  http://%s.local/\n", home_ssid.c_str(), b, HOSTNAME);
  }
}

// ---- HTTP helpers ------------------------------------------------------------------------
esp_err_t send_json(httpd_req_t *r, const std::string &body) {
  httpd_resp_set_type(r, "application/json");
  httpd_resp_set_hdr(r, "Cache-Control", "no-store");
  return httpd_resp_send(r, body.c_str(), body.size());
}

std::string body_of(httpd_req_t *r) {
  std::string b;
  if (r->content_len <= 0 || r->content_len > 4096) return b;
  b.resize(r->content_len);
  int got = 0;
  while (got < (int) r->content_len) {
    int n = httpd_req_recv(r, &b[got], r->content_len - got);
    if (n <= 0) return "";
    got += n;
  }
  return b;
}

std::string field(const std::string &body, const char *key) {
  std::string v(body.size() + 1, '\0');
  if (httpd_query_key_value(body.c_str(), key, &v[0], v.size()) != ESP_OK) return "";
  std::string o;
  for (size_t i = 0; i < v.size() && v[i]; i++) {   // form encoding: '+' and %XX
    if (v[i] == '+') o += ' ';
    else if (v[i] == '%' && i + 2 < v.size() && v[i + 1] && v[i + 2]) {
      char h[3] = {v[i + 1], v[i + 2], 0};
      o += (char) strtol(h, nullptr, 16);
      i += 2;
    } else o += v[i];
  }
  return o;
}

esp_err_t answer(httpd_req_t *r, const std::string &err) {
  return send_json(r, err.empty() ? "{\"ok\":true}" : "{\"ok\":false,\"error\":" + jstr(err) + "}");
}

// Did the request come over the tool's own Wi-Fi (192.168.4.1)?
bool via_own_wifi(httpd_req_t *r) {
  int fd = httpd_req_to_sockfd(r);
  sockaddr_storage a{};
  socklen_t l = sizeof a;
  if (getsockname(fd, (sockaddr *) &a, &l) != 0) return false;
  uint32_t ip = 0;
  if (a.ss_family == AF_INET) {
    ip = ((sockaddr_in *) &a)->sin_addr.s_addr;
  } else if (a.ss_family == AF_INET6) {
    const uint8_t *b = ((sockaddr_in6 *) &a)->sin6_addr.s6_addr;   // IPv4-mapped ::ffff:a.b.c.d
    memcpy(&ip, b + 12, 4);
  }
  return ip == inet_addr("192.168.4.1");
}

// From the home network: HTTP Basic, any user name, the tool's Wi-Fi password.
bool authorised(httpd_req_t *r) {
  if (via_own_wifi(r)) return true;
  char h[160] = {0};
  if (httpd_req_get_hdr_value_str(r, "Authorization", h, sizeof h) == ESP_OK && strncmp(h, "Basic ", 6) == 0) {
    unsigned char dec[120];
    size_t n = 0;
    if (mbedtls_base64_decode(dec, sizeof dec - 1, &n, (const unsigned char *) h + 6, strlen(h + 6)) == 0) {
      dec[n] = 0;
      const char *colon = strchr((const char *) dec, ':');
      if (colon && ap_pw == colon + 1) return true;
    }
  }
  httpd_resp_set_status(r, "401 Unauthorized");
  httpd_resp_set_hdr(r, "WWW-Authenticate", "Basic realm=\"Shelly Swiss Knife (the tool's Wi-Fi password)\"");
  httpd_resp_send(r, "login required", HTTPD_RESP_USE_STRLEN);
  return false;
}

// ---- handlers -------------------------------------------------------------------------------
esp_err_t h_index(httpd_req_t *r) {
  httpd_resp_set_type(r, "text/html; charset=utf-8");
  httpd_resp_set_hdr(r, "Cache-Control", "no-store");
  return httpd_resp_send(r, index_html_start, index_html_end - index_html_start - 1);
}
esp_err_t h_devices(httpd_req_t *r) { return send_json(r, ble::devices_json()); }
esp_err_t h_job(httpd_req_t *r) { return send_json(r, ble::job_json()); }
esp_err_t h_events(httpd_req_t *r) {
  char q[32] = {0}, v[16] = {0};
  uint32_t since = 0;
  if (httpd_req_get_url_query_str(r, q, sizeof q) == ESP_OK && httpd_query_key_value(q, "since", v, sizeof v) == ESP_OK)
    since = (uint32_t) strtoul(v, nullptr, 10);
  return send_json(r, ble::events_json(since));
}
esp_err_t h_info(httpd_req_t *r) {
  return send_json(r, "{\"ssid\":" + jstr(ssid) + ",\"version\":" + jstr(SSK_VERSION) +
                          ",\"default_password\":" + (ap_pw == DEFAULT_PASSWORD ? "true" : "false") +
                          ",\"home\":{\"ssid\":" + jstr(home_ssid) + ",\"connected\":" +
                          (home_connected ? "true" : "false") + ",\"ip\":" + jstr(home_ip) + ",\"error\":" + jstr(home_error) +
                          ",\"host\":" + jstr(std::string(HOSTNAME) + ".local") + "}}");
}
esp_err_t h_encrypt(httpd_req_t *r) {
  auto b = body_of(r);
  return answer(r, ble::start_encrypt(field(b, "mac"), field(b, "pin")));
}
esp_err_t h_readkey(httpd_req_t *r) {
  auto b = body_of(r);
  return answer(r, ble::start_read_key(field(b, "mac"), field(b, "pin")));
}
esp_err_t h_reset(httpd_req_t *r) {
  auto b = body_of(r);
  return answer(r, ble::start_factory_reset(field(b, "mac"), field(b, "pin")));
}
esp_err_t h_verify(httpd_req_t *r) {
  auto b = body_of(r);
  return answer(r, ble::set_verify(field(b, "mac"), field(b, "key")));
}
esp_err_t h_name(httpd_req_t *r) {
  auto b = body_of(r);
  return answer(r, ble::set_name(field(b, "mac"), field(b, "name")));
}
esp_err_t h_names_get(httpd_req_t *r) { return send_json(r, ble::names_json()); }
esp_err_t h_names_import(httpd_req_t *r) {
  auto b = body_of(r);
  cJSON *j = cJSON_Parse(field(b, "json").c_str());
  if (!cJSON_IsObject(j)) { cJSON_Delete(j); return answer(r, "not a JSON object like {\"AA:BB:CC:DD:EE:FF\": \"name\"}"); }
  int ok = 0;
  std::string err;
  cJSON *it = nullptr;
  cJSON_ArrayForEach(it, j) {
    if (!cJSON_IsString(it)) continue;
    std::string e = ble::set_name(it->string, it->valuestring);
    if (e.empty()) ok++;
    else if (err.empty()) err = std::string(it->string) + ": " + e;
  }
  cJSON_Delete(j);
  return send_json(r, "{\"ok\":" + std::string(err.empty() ? "true" : "false") + ",\"imported\":" +
                          std::to_string(ok) + ",\"error\":" + jstr(err) + "}");
}
esp_err_t h_forget(httpd_req_t *r) { return answer(r, ble::forget_bonds()); }
void restart_soon() {
  vTaskDelay(pdMS_TO_TICKS(600));
  esp_restart();
}

// Firmware update from the page: the raw app image (…-update.bin) as the request body.
// It goes into the other app slot; the tool boots it, and the bootloader goes back to the
// old one if the new one does not get its web server up (rollback). Settings stay.
esp_err_t h_firmware(httpd_req_t *r) {
  const esp_partition_t *slot = esp_ota_get_next_update_partition(nullptr);
  if (!slot) return answer(r, "no update slot (flash the full image once over USB)");
  if (r->content_len < fwcheck::NEED) return answer(r, "the file is too short to be a firmware");
  if (r->content_len > slot->size) return answer(r, "the file is larger than the update slot");
  static uint8_t buf[2048];
  size_t got = 0, total = r->content_len;
  esp_ota_handle_t ota = 0;
  bool begun = false;
  std::string err, version;
  while (got < total) {
    // the first chunk must hold the image and app headers: read at least that much
    int n = 0;
    size_t want = std::min(sizeof buf, total - got);
    while (true) {
      int k = httpd_req_recv(r, (char *) buf + n, want - n);
      if (k == HTTPD_SOCK_ERR_TIMEOUT) continue;
      if (k <= 0) break;
      n += k;
      if (begun || (size_t) n >= fwcheck::NEED) break;
    }
    if (n <= 0 || (!begun && (size_t) n < fwcheck::NEED)) {
      err = "the upload broke off";
      break;
    }
    if (!begun) {
      // check the headers before anything is written to flash
      err = fwcheck::check(buf, n, "shelly-swiss-knife", version);
      if (!err.empty()) break;
      if (esp_ota_begin(slot, OTA_WITH_SEQUENTIAL_WRITES, &ota) != ESP_OK) {
        err = "could not start the update";
        break;
      }
      begun = true;
      printf("Firmware update to %s: receiving %u bytes...\n", version.c_str(), (unsigned) total);
    }
    if (esp_ota_write(ota, buf, n) != ESP_OK) {
      err = "writing the update failed";
      break;
    }
    got += n;
  }
  if (err.empty()) {
    esp_err_t e = esp_ota_end(ota);
    begun = false;
    if (e == ESP_ERR_OTA_VALIDATE_FAILED) err = "the file is damaged (checksum)";
    else if (e != ESP_OK) err = "finishing the update failed";
    else if (esp_ota_set_boot_partition(slot) != ESP_OK) err = "could not select the new firmware";
  }
  if (begun) esp_ota_abort(ota);
  if (!err.empty()) {
    printf("Firmware update: %s\n", err.c_str());
    // drain what is left so the browser gets the answer instead of a reset connection
    while (got < total) {
      int n = httpd_req_recv(r, (char *) buf, std::min(sizeof buf, total - got));
      if (n <= 0 && n != HTTPD_SOCK_ERR_TIMEOUT) break;
      if (n > 0) got += n;
    }
    return answer(r, err);
  }
  send_json(r, "{\"ok\":true,\"version\":" + jstr(version) + "}");
  printf("Firmware update: %s written, restarting\n", version.c_str());
  restart_soon();
  return ESP_OK;
}
esp_err_t h_wifipw(httpd_req_t *r) {
  auto b = body_of(r);
  std::string pw = field(b, "password");
  if (pw.size() < 8 || pw.size() > 63) return answer(r, "the password must be 8 to 63 characters");
  if (nvs_put("wifi_pw", pw) != ESP_OK) return answer(r, "could not save");
  answer(r, "");
  restart_soon();
  return ESP_OK;
}
esp_err_t h_home(httpd_req_t *r) {
  auto b = body_of(r);
  std::string s = field(b, "ssid"), pw = field(b, "password"), tool = field(b, "tool_password");
  if (!s.empty()) {
    // The tool's own password is also the login from the home network, so the well-known
    // default is not good enough there. It can be set in the same step: one restart, not two.
    if (!tool.empty() && (tool.size() < 8 || tool.size() > 63))
      return answer(r, "the tool's new password must be 8 to 63 characters");
    if (ap_pw == DEFAULT_PASSWORD && (tool.empty() || tool == DEFAULT_PASSWORD))
      return answer(r, "give this tool a password of its own as well: it is the login from your home network");
    if (s.size() > 32) return answer(r, "the network name is at most 32 characters");
    if (pw.size() > 63) return answer(r, "the password is at most 63 characters");
  }
  if (!s.empty() && !tool.empty() && nvs_put("wifi_pw", tool) != ESP_OK) return answer(r, "could not save");
  if (nvs_put("home_ssid", s) != ESP_OK || nvs_put("home_pw", s.empty() ? "" : pw) != ESP_OK)
    return answer(r, "could not save");
  answer(r, "");
  restart_soon();
  return ESP_OK;
}
// captive portal: anything else goes to the page
esp_err_t h_other(httpd_req_t *r, httpd_err_code_t) {
  httpd_resp_set_status(r, "302 Found");
  httpd_resp_set_hdr(r, "Location", via_own_wifi(r) ? "http://192.168.4.1/" : "/");
  return httpd_resp_send(r, nullptr, 0);
}

esp_err_t guarded(httpd_req_t *r) {
  if (!authorised(r)) return ESP_OK;
  return ((esp_err_t(*)(httpd_req_t *)) r->user_ctx)(r);
}

void add(httpd_handle_t s, const char *uri, httpd_method_t m, esp_err_t (*fn)(httpd_req_t *)) {
  httpd_uri_t u{};
  u.uri = uri;
  u.method = m;
  u.handler = guarded;
  u.user_ctx = (void *) fn;
  httpd_register_uri_handler(s, &u);
}

}  // namespace

// BOOT button (GPIO9 on the C3 SuperMini) held for 5 s while the tool runs: back to the
// default Wi-Fi password and no home network, then restart. Pairings and names are kept.
// (Not at power-on: GPIO9 low at reset puts the C3 in download mode.)
void boot_button_task(void *) {
  gpio_config_t g{};
  g.pin_bit_mask = 1ULL << GPIO_NUM_9;
  g.mode = GPIO_MODE_INPUT;
  g.pull_up_en = GPIO_PULLUP_ENABLE;
  gpio_config(&g);
  int held = 0;
  for (;;) {
    vTaskDelay(pdMS_TO_TICKS(100));
    if (gpio_get_level(GPIO_NUM_9) != 0) {
      if (held >= 5) printf("BOOT released - nothing changed\n");
      held = 0;
      continue;
    }
    if (++held == 5) printf("BOOT held: keep holding to reset the Wi-Fi settings...\n");
    if (held == 50) {
      nvs_put("wifi_pw", "");
      nvs_put("home_ssid", "");
      nvs_put("home_pw", "");
      printf("Wi-Fi settings reset: password \"%s\", no home network. Pairings and names kept. Restarting.\n",
             DEFAULT_PASSWORD);
      vTaskDelay(pdMS_TO_TICKS(300));
      esp_restart();
    }
  }
}

void start() {
  xTaskCreate(boot_button_task, "bootbtn", 2560, nullptr, 3, nullptr);
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_create_default_wifi_ap();
  wifi_init_config_t wc = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&wc));

  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
  char s[33];
  snprintf(s, sizeof s, "Shelly-Swiss-Knife-%02X%02X", mac[4], mac[5]);
  ssid = s;
  ap_pw = nvs_str("wifi_pw");
  if (ap_pw.size() < 8) ap_pw = DEFAULT_PASSWORD;
  home_ssid = nvs_str("home_ssid");
  home_pw = nvs_str("home_pw");
  bool sta = !home_ssid.empty() && ap_pw != DEFAULT_PASSWORD;

  wifi_config_t c{};
  memcpy(c.ap.ssid, ssid.data(), ssid.size());
  c.ap.ssid_len = ssid.size();
  memcpy(c.ap.password, ap_pw.data(), ap_pw.size());
  c.ap.channel = 6;   // with a home Wi-Fi the radio follows the home network's channel
  c.ap.max_connection = 3;
  c.ap.authmode = WIFI_AUTH_WPA2_PSK;
  c.ap.pmf_cfg.required = false;
  ESP_ERROR_CHECK(esp_wifi_set_mode(sta ? WIFI_MODE_APSTA : WIFI_MODE_AP));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &c));
  if (sta) {
    esp_netif_t *n = esp_netif_create_default_wifi_sta();
    esp_netif_set_hostname(n, HOSTNAME);
    esp_timer_create_args_t ta{};
    ta.callback = retry_cb;
    ta.name = "wifi-retry";
    esp_timer_create(&ta, &t_retry);
    esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_wifi, nullptr);
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_wifi, nullptr);
    wifi_config_t sc{};
    memcpy(sc.sta.ssid, home_ssid.data(), home_ssid.size());
    memcpy(sc.sta.password, home_pw.data(), home_pw.size());
    sc.sta.threshold.authmode = home_pw.empty() ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA2_PSK;
    sc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    sc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;   // the strongest access point, not the first found
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sc));
    if (mdns_init() == ESP_OK) {
      mdns_hostname_set(HOSTNAME);
      mdns_instance_name_set("Shelly Swiss Knife");
      mdns_service_add(nullptr, "_http", "_tcp", 80, nullptr, 0);
    }
  }
  ESP_ERROR_CHECK(esp_wifi_start());
  printf("\n=== Shelly Swiss Knife %s ===\nWi-Fi: %s  password: %s\nThen open http://192.168.4.1/\n%s\n",
         SSK_VERSION, ssid.c_str(), ap_pw == DEFAULT_PASSWORD ? DEFAULT_PASSWORD : "(your own)",
         sta ? ("Joining home Wi-Fi \"" + home_ssid + "\"...").c_str() : "");

  xTaskCreate(dns_task, "dns", 3072, nullptr, 5, nullptr);

  httpd_config_t hc = HTTPD_DEFAULT_CONFIG();
  hc.max_uri_handlers = 20;
  hc.lru_purge_enable = true;
  hc.stack_size = 8192;
  hc.recv_wait_timeout = 15;
  httpd_handle_t srv = nullptr;
  ESP_ERROR_CHECK(httpd_start(&srv, &hc));
  add(srv, "/", HTTP_GET, h_index);
  add(srv, "/api/info", HTTP_GET, h_info);
  add(srv, "/api/devices", HTTP_GET, h_devices);
  add(srv, "/api/job", HTTP_GET, h_job);
  add(srv, "/api/events", HTTP_GET, h_events);
  add(srv, "/api/encrypt", HTTP_POST, h_encrypt);
  add(srv, "/api/read-key", HTTP_POST, h_readkey);
  add(srv, "/api/factory-reset", HTTP_POST, h_reset);
  add(srv, "/api/verify", HTTP_POST, h_verify);
  add(srv, "/api/forget-bonds", HTTP_POST, h_forget);
  add(srv, "/api/name", HTTP_POST, h_name);
  add(srv, "/api/names", HTTP_GET, h_names_get);
  add(srv, "/api/names", HTTP_POST, h_names_import);
  add(srv, "/api/wifi-password", HTTP_POST, h_wifipw);
  add(srv, "/api/home-wifi", HTTP_POST, h_home);
  add(srv, "/api/firmware", HTTP_POST, h_firmware);
  httpd_register_err_handler(srv, HTTPD_404_NOT_FOUND, h_other);

  // We got this far: the new firmware works. Keep it (no rollback at the next boot).
  const esp_partition_t *run = esp_ota_get_running_partition();
  esp_ota_img_states_t st;
  if (esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
    esp_ota_mark_app_valid_cancel_rollback();
    printf("Firmware %s marked valid\n", SSK_VERSION);
  }
}

}  // namespace web
