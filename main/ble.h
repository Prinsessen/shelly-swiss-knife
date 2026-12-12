// Bluetooth side of Shelly Swiss Knife: a scanner that keeps a table of the
// BLU devices nearby, a live event log (sniffer / verify), and one GATT job at
// a time (encrypt, read key, factory reset).
#pragma once

#include <cstdint>
#include <string>

namespace ble {

void start();

std::string devices_json();
std::string job_json();
std::string events_json(uint32_t since);

// Each returns "" when the job started, otherwise why not.
std::string start_encrypt(const std::string &mac, const std::string &new_pin);   // new_pin "" = random
std::string start_read_key(const std::string &mac, const std::string &pin);
std::string start_factory_reset(const std::string &mac, const std::string &pin);
std::string set_verify(const std::string &mac, const std::string &key_hex);       // key "" = stop
std::string forget_bonds();
std::string set_name(const std::string &mac, const std::string &label);   // "" = remove
std::string names_json();   // {"AA:BB:..":"label", ...}

}  // namespace ble
