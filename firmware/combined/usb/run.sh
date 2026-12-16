#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Host-only. Use the same offline managed_components directory as Phase B.
set -euo pipefail
[[ $# == 1 ]] || { echo "usage: $0 MANAGED_COMPONENTS" >&2; exit 2; }
here=$(dirname "$0")
oath="$here/../../oath"
components=$(realpath "$1")
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
(
    cd "$oath"
    python3 -B -c 'from pathlib import Path
import sys, build_lab
build_lab.stage_usb(Path(sys.argv[1]), Path(sys.argv[2]))' "$components" "$out"
)
touch "$out/esp_attr.h"
printf 'typedef int esp_err_t;\n#define ESP_OK 0\n' >"$out/esp_err.h"
printf '#include <stdint.h>\nint esp_efuse_mac_get_default(uint8_t *mac);\n' >"$out/esp_mac.h"
cat >"$out/tusb_config.h" <<'CONFIG'
#define CFG_TUSB_MCU OPT_MCU_NONE
#define CFG_TUSB_RHPORT0_MODE (OPT_MODE_DEVICE | OPT_MODE_FULL_SPEED)
#define TUP_DCD_ENDPOINT_MAX 3
#define CFG_TUD_INTERFACE_MAX 2
#define CFG_TUD_HID_EP_BUFSIZE 64
CONFIG

stack="$out/components/tinyusb/src"
build=("${CC:-cc}" -std=c11 -O2 -ffunction-sections -Wall -Wextra -Werror -I"$oath/main" -I"$out"
       -I"$out/components/esp_tinyusb/include" -I"$stack")
# Keep the original CCID-only build guard. Expose its driver to the test adapter.
"${build[@]}" -Dusbd_app_driver_get_cb=ccid_driver_cb -c "$oath/main/usb.c" -o "$out/usb.o"
"${build[@]}" -Wl,--gc-sections -DCFG_TUD_HID=1 "$stack/device/usbd.c" "$stack/tusb.c" \
    "$stack/common/tusb_fifo.c" "$stack/class/hid/hid_device.c" \
    "$out/usb.o" "$oath/main/ccid.c" "$here/test_composite.c" -o "$out/test"
timeout 5 "$out/test"
echo "Composite CCID and FIDO HID transport simulation passed"
