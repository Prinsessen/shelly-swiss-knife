#!/bin/sh
# Host tests: the decryptor, the BTHome decoder and the Shelly advert parser,
# against the mbedtls ESP-IDF ships (built once into a temp dir, no cmake).
#   MBEDTLS_SRC defaults to $IDF_PATH or ~/esp/esp-idf components/mbedtls/mbedtls
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
IDF=${IDF_PATH:-$HOME/esp/esp-idf}
SRC=${MBEDTLS_SRC:-$IDF/components/mbedtls/mbedtls}
OUT=${TMPDIR:-/tmp}/ssk-mbedtls
if [ ! -f "$OUT/library/libmbedcrypto.a" ]; then
  mkdir -p "$OUT" && cp -r "$SRC/." "$OUT/"
  make -s -j8 -C "$OUT/library" libmbedcrypto.a >/dev/null
fi
g++ -std=c++17 -Wall -Wextra -Werror -I"$OUT/include" -o "$OUT/all_test" \
  "$HERE/all_test.cpp" "$OUT/library/libmbedcrypto.a"
"$OUT/all_test"
