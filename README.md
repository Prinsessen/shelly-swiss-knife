# Shelly Swiss Knife

![Shelly Swiss Knife: an ESP32-C3 board as a pocket knife, with Bluetooth, Wi-Fi, a blade and a key](docs/hero.png)

A pocket tool for **Shelly BLU** Bluetooth devices, built on a 3-euro
**ESP32-C3 SuperMini**. From a web page on your phone it can:

- list the Shelly BLU and BTHome devices nearby, and show which one is in
  **pairing mode**
- **Encrypt**: turn on BTHome encryption and give you the device's **PIN** and **key**
- **Read key**: read the key of a device that is already encrypted, given its PIN
- **Verify**: decrypt the device's messages live, to prove a key works
- **Factory reset** a device over Bluetooth
- show every BTHome message nearby, decoded (**Live messages**)
- remember **your names** for the devices, with export/import as text
- join your **home Wi-Fi** as well, so a computer there can open the page and
  copy keys straight into your configuration
- **update itself** from the page, keeping its settings

You do not need the Shelly app, a Shelly account, a Shelly gateway or any cloud.

> Not affiliated with Shelly Group. Use at your own risk.

## Why

An unencrypted BLU button can be faked: anyone in Bluetooth range can send a
packet with your button's address, and whatever the button opens, opens. BTHome
encryption (AES-CCM with a per-device key and a rising counter) stops that, and
Home Assistant, ESPHome and other receivers can decrypt it, **if** you have the key.

The Shelly app only turns encryption on if you assign the device to a Shelly
gateway (a Shelly plug or relay that forwards it to Shelly's cloud). This tool
does the same Bluetooth steps itself, from Shelly's own published BLE documentation.

## What you need

- An **ESP32-C3 SuperMini** (or another ESP32-C3 board with 4 MB flash)
- A USB-C cable and a computer with Chrome or Edge to flash it once

## Install

Each release has two files:

| File | For |
|---|---|
| `shelly-swiss-knife-<version>-esp32c3.bin` | the **first install** over USB. Erases the board, settings included |
| `shelly-swiss-knife-<version>-esp32c3-update.bin` | **updates** from the tool's own page (see [Update](#update)). Settings stay |

First install:

1. Download `shelly-swiss-knife-<version>-esp32c3.bin` from the
   [Releases](../../releases) page.
2. Open <https://espressif.github.io/esptool-js/> in Chrome or Edge, click
   **Connect** and pick the board's USB port. (If it does not show up: hold
   **BOOT**, press **RESET**, release BOOT.)
3. Flash address **0x0**, the downloaded file, then **Program**.
4. Press **RESET** on the board.

Or with esptool:

```sh
esptool.py --chip esp32c3 write_flash -e 0x0 shelly-swiss-knife-<version>-esp32c3.bin
```

## Update

**Settings -> Firmware update**: pick the `-update.bin` file and press **Update**.
The new firmware goes into the second app slot and the tool restarts with it.
Names, pairings and Wi-Fi settings stay. If the new firmware does not get its
web page up, the tool goes back to the old one by itself.

The file is checked before anything is written: an image for another chip,
another firmware, or the full first-install image is refused with the reason.

Do not flash the full image again to update: it erases the settings.

## Use

1. Power the board (any USB charger or power bank).
2. On your phone, join the Wi-Fi **Shelly-Swiss-Knife-XXXX**, password
   **swissknife**. The page opens by itself; otherwise go to <http://192.168.4.1/>.
   Change the password under **Settings** (the tool restarts; join again with
   the new password - on a phone, forget the network first).
3. Put the Shelly device in **pairing mode**: hold its button for **more than 10
   seconds**. It stays in pairing mode for one minute, and the list marks it
   **PAIRING**.
4. Tap it in the list. Type its **PIN** if it has one, and choose an action.
   Give it a **name** while you are there: every BLU Button1 is called
   "BLU Button1" otherwise.

### Encrypt

Leave the PIN field empty for a random PIN, or type your own six digits, then
**Encrypt**. The device takes the PIN, restarts and makes a new random key; the
tool reconnects and shows the **PIN** and the **key**.

- **Save both** where you keep your passwords. The tool does not store keys.
- The PIN is needed to connect to the device again (read the key, factory reset).
- Encryption can only be turned off by a **factory reset**. A new PIN gives a new key.
- Right after, **Verify** runs with the new key: press the device and watch
  "decrypted OK" appear under **Live messages**.

The key goes into your receiver: in **Home Assistant's BTHome** integration as
the *bindkey*; in **ESPHome** wherever your BTHome decoder takes a key (the page
also gives a `secrets.yaml` line).

### Read key

For a device that is already encrypted: put it in pairing mode, type its PIN,
**Read key**.

### Verify

Type or paste a key and press **Verify**, then press the device. Each message
that decrypts shows as "decrypted OK" with its counter and content; a wrong key
says so. A counter that goes backwards is flagged (a played-back message).

### Factory reset

Puts the device back to default settings, unencrypted. An encrypted device needs
its PIN. (Without the tool: take the battery out, put it back and hold the
button for 30 seconds right away.)

### Settings

- **This tool's Wi-Fi password** (8 to 63 characters). It is also the login
  from your home network.
- **Home Wi-Fi**: the tool joins your network as well and keeps its own Wi-Fi.
  Open it from a computer at the address the page shows, or at
  <http://shelly-swiss-knife.local/> where mDNS reaches (the same network
  segment). From the home network the page asks for a login: any user name,
  the tool's Wi-Fi password. While the tool still has the default password,
  the form asks for a new one in the same step, as the default is no login.
  The tool sees **2.4 GHz** networks only, WPA2/WPA3-personal (not
  802.1X/enterprise). If it cannot join, the page says why.
  The login is HTTP Basic over plain HTTP: fine on a home network, do not
  forward the tool to the internet.
- **Names**: **Export** puts your names in the text field as JSON (copy it
  somewhere safe), **Import** reads them back, also into another Swiss Knife.
  Names live on the tool, never on the device.
- **Firmware update**: see [Update](#update).
- **Forget pairings**: clears the Bluetooth pairings the tool remembers.

**Locked out?** Hold the board's **BOOT** button for **5 seconds** while it
runs: the Wi-Fi password goes back to `swissknife`, the home network is
forgotten, and the tool restarts. Names and pairings stay. (Not while powering
up: BOOT held at reset puts the ESP32-C3 in download mode.)

## Supported devices

Everything is from Shelly's BLE documentation
(<https://shelly-api-docs.shelly.cloud/docs-ble/common>): the Shelly service and
its Passkey, Encryption key and Factory reset characteristics, common to the
BLU family. Tested so far:

| Device | Encrypt | Read key | Verify | Factory reset |
|---|---|---|---|---|
| BLU Button1 (SBBT-002C) | yes | yes | yes | yes |

Reports for other BLU devices are welcome (open an issue).

## How it works

- **Pairing**: NimBLE central, LE Secure Connections, bonding. The tool
  presents itself as keyboard-only, so an encrypted device can ask for its PIN
  as a BLE passkey, which the tool supplies.
- **Encrypt**: writes the PIN (uint32 little-endian) to the Passkey
  characteristic `0ffb7104-860c-49ae-8989-1f946d5f6c03`. A BLU Button1 drops the
  link the moment it takes the PIN (it restarts); the tool counts that as done,
  reconnects with the bond and reads the key from
  `eb0fb41b-af4b-4724-a6f9-974f55aba81a` (16 bytes, readable over an
  encrypted, bonded link only).
- **Decrypting** follows <https://bthome.io/encryption/>: nonce = MAC (6) +
  `D2 FC` + device-info byte + counter (4), AES-CCM with a 4-byte MIC, no
  associated data.
- **Wi-Fi**: the tool runs its own access point with a captive portal (DNS
  answers on its own Wi-Fi only). With a home network set it runs as access
  point and station at once; it does not scan for the home network while
  someone is connected to its own Wi-Fi, since a scan takes the radio off its
  channel for a moment.
- **Updates**: two app slots (`partitions.csv`) with rollback; the new
  firmware marks itself valid once its web server is up.
- **Stored on the board**: the Wi-Fi password, the home network, your names
  and the Bluetooth pairings. Never keys or PINs.

## Build

ESP-IDF 5.5:

```sh
idf.py set-target esp32c3
idf.py build
idf.py -p PORT flash monitor
```

Release files (from the build directory):

```sh
esptool.py --chip esp32c3 merge_bin -o shelly-swiss-knife-<version>-esp32c3.bin \
  --flash_mode dio --flash_size 4MB @flash_args
cp shelly-swiss-knife.bin shelly-swiss-knife-<version>-esp32c3-update.bin
```

Host tests (decryption against the bthome.io and bthome-ble test vectors, the
BTHome decoder, the Shelly advert parser, the update file check):

```sh
tests/run.sh                 # BUILD=build tests/run.sh also checks the built files
```

## Licence

MIT, see [LICENSE](LICENSE).
