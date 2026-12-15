#!/bin/bash
# Host-only known-answer tests. Use the trusted, pinned M01 checkouts.
set -euo pipefail
umask 077
export GIT_OPTIONAL_LOCKS=0 GIT_NO_REPLACE_OBJECTS=1
base=$(cd "$(dirname "$0")" && pwd)
sdk=${1:?supply pinned Pico Keys SDK directory}
sdk=$(cd "$sdk" && pwd)
mbed="$sdk/third-party/mbedtls"
test "$(git -C "$sdk" rev-parse HEAD)" = c9a722795cc8ded53738fd5a7d2a854c4d2d7e48
test "$(git -C "$mbed" rev-parse HEAD)" = 82e69999f91126589a28b70dd75b69fbcabe2711
git -C "$sdk" diff --quiet HEAD -- config/mbedtls_config.h
git -C "$mbed" diff --quiet HEAD -- include library

work=$(mktemp -d /tmp/piv-kat.XXXXXXXX)
trap 'rm -f -- "$work/test" && rmdir "$work"' EXIT
cc -std=c11 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections \
   -DMBEDTLS_CONFIG_FILE="\"$sdk/config/mbedtls_config.h\"" \
   -UMBEDTLS_AES_ALT -UMBEDTLS_GCM_ALT -I"$mbed/include" -I"$mbed/library" \
   "$base/kat.c" "$mbed"/library/{aes,gcm,cipher,cipher_wrap,platform_util,constant_time,des,chacha20,chachapoly,poly1305,ccm}.c \
   -o "$work/test"
"$work/test"
