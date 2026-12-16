#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Runs only inside the disposable measurement container.
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=1787518681
test "$(git -c safe.directory=/opt/esp/idf -C "$IDF_PATH" rev-parse HEAD)" = 8c750b088c7cd857d079c0eeb495da199b359461
CC=xtensa-esp32s3-elf-gcc
test "$("$CC" -dumpfullversion)" = 14.2.0
test "$PWD" = /work
python3 -m pip --isolated install --disable-pip-version-check --no-index --no-deps \
    --require-hashes --target /tmp/generator --find-links=/work/wheels -r requirements.txt
export PYTHONPATH=/tmp/generator

cmake -G Ninja -S canokey-crypto -B crypto -DCMAKE_SYSTEM_NAME=Generic \
  -DCMAKE_C_COMPILER=xtensa-esp32s3-elf-gcc -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
  -DCMAKE_C_FLAGS="-Os -ffunction-sections -fdata-sections -fstack-usage -mlongcalls" \
  -DGEN_FILES=ON -DTF_PSA_CRYPTO_USER_CONFIG_FILE=/work/platform.h -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
ninja -C crypto -j 5 canokey-crypto
python3 -IB scripts/gen_ctap_get_info.py --headers applets/ctap/{ctap-internal.h,cose-key.h} firmware-version.h \
  --restrict-algorithms 1 --credential-id-size 70 --output ctap_get_info_cbor.inc

compile_applets() {
    local dir=$1 library=$2 f
    shift 2
    inc=(-I. -Iinclude -Icanokey-crypto/include -Ilittlefs -Itinycbor/src -Iinterfaces/USB/class/{ccid,ctaphid,kbdhid} -Ishim -Icanokey-crypto/tf-psa-crypto/include -I"$library"/tf-psa-crypto/include -Icanokey-crypto/tf-psa-crypto/drivers/builtin/include)
    flags=(-Os -ffunction-sections -fdata-sections -fstack-usage -std=gnu11
               -DENABLE_IFACE_CCID=1 -DENABLE_IFACE_CTAPHID=1 -DENABLE_NFC=0 -DENABLE_APPLET_NDEF=0
               -DENABLE_IFACE_WEBUSB=0 -DENABLE_IFACE_KBDHID=0 -DENABLE_PASS=0
               -DUSE_MBEDCRYPTO -DMBEDTLS_ECP_DP_ED25519_ENABLED
               -DCTAP_RESTRICT_ALGORITHMS=1 -DCBOR_STATIC_DEFINE -DCBOR_NO_FLOATING_POINT
               -DCBOR_PARSER_MAX_RECURSIONS=4 -DLFS_NO_MALLOC -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR)
    mkdir "$dir"
    for f in src/*.c applets/*/*.c littlefs/*.c tinycbor/src/*.c interfaces/USB/class/*/*.c; do
        "$CC" "${flags[@]}" "${inc[@]}" "$@" -c "$f" -o "$dir/${f//\//_}.o"
    done
}
compile_applets objects crypto -mlongcalls '-DTF_PSA_CRYPTO_USER_CONFIG_FILE="/work/platform.h"'
roots=(device_init device_loop applets_install applets_poweroff fs_mount fs_format
       CCID_Init CCID_OutEvent CCID_InFinished CCID_AuxInFinished CCID_AbortPendingCommand
       CTAPHID_Init CTAPHID_OutEvent CTAPHID_TxContinue CTAPHID_TxReset set_touch_result)
for mode in three four; do
    obj=()
    for f in objects/*.o; do
        if [[ "$mode" == three && "$f" == objects/applets_oath_oath.c.o ]]; then continue; fi
        obj+=("$f")
    done
    xtensa-esp32s3-elf-ld -r --gc-sections "${roots[@]/#/-u}" "${obj[@]}" \
        --start-group crypto/libcanokey-crypto.a crypto/tf-psa-crypto/core/libtfpsacrypto.a \
        --end-group -Map="$mode.map" -o "$mode.o"
    xtensa-esp32s3-elf-size "$mode.o" > "$mode.size"
    xtensa-esp32s3-elf-nm "$mode.o" > "$mode.nm"
    xtensa-esp32s3-elf-nm -S --size-sort "$mode.o" > "$mode.sizes"
done
xtensa-esp32s3-elf-readelf -Wr four.o > four.reloc

cmake -G Ninja -S canokey-crypto -B hostcrypto -DGEN_FILES=ON -DCMAKE_C_COMPILER=gcc -DCMAKE_C_FLAGS="-O1 -ffunction-sections -fdata-sections"
ninja -C hostcrypto -j 5 canokey-crypto
CC=gcc
compile_applets host hostcrypto
gcc "${inc[@]}" "${flags[@]}" -Wall -Werror -Wl,--gc-sections native.c check_selection.c host/*.o \
    -Wl,--start-group hostcrypto/libcanokey-crypto.a hostcrypto/tf-psa-crypto/core/libtfpsacrypto.a \
    -Wl,--end-group -o native
ulimit -c 0
timeout 65 python3 -B exercise.py
