#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Optional argument: an offline managed_components directory with both TinyUSB pins.
set -euo pipefail
here=$(dirname "$0")
main="$here/../../main"
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
build=("${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -I"$main")
"${build[@]}" "$main/ccid.c" "$here/test_ccid.c" -o "$out/ccid"
timeout 5 "$out/ccid"
echo "CCID framing and slot simulation passed"

if (( $# )); then
    # Stage the pinned TinyUSB stack. Simulate IDF, the controller and the applet.
    components=$(realpath "$1")
    (
        cd "$here/../.."
        python3 -B -c 'from pathlib import Path
import sys, build_lab
build_lab.stage_usb(Path(sys.argv[1]), Path(sys.argv[2]))' "$components" "$out"
    )
    touch "$out/esp_attr.h"
    printf 'typedef int esp_err_t;\n#define ESP_OK 0\n' >"$out/esp_err.h"
    printf '#include <stdint.h>\nint esp_efuse_mac_get_default(uint8_t *mac);\n' >"$out/esp_mac.h"
    printf '#define CFG_TUSB_MCU OPT_MCU_NONE\n#define CFG_TUSB_RHPORT0_MODE (OPT_MODE_DEVICE | OPT_MODE_FULL_SPEED)\n#define TUP_DCD_ENDPOINT_MAX 8\n' >"$out/tusb_config.h"
    stack="$out/components/tinyusb/src"
    build+=(-ffunction-sections -I"$out" -I"$out/components/esp_tinyusb/include" -I"$stack")
    # Match the TinyUSB CMake exception for a zero built-in driver count.
    "${build[@]}" -Wno-type-limits -c "$stack/device/usbd.c" -o "$out/usbd.o"
    "${build[@]}" -Wl,--gc-sections "$out/usbd.o" "$stack/tusb.c" "$stack/common/tusb_fifo.c" \
        "$main/ccid.c" "$main/usb.c" "$here/test_usb.c" -o "$out/usb"
    timeout 5 "$out/usb"
    echo "USB descriptors and callback simulation passed"
fi
